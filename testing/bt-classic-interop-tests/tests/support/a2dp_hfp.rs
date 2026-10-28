//! Shared live harness for switching one link from A2DP to HFP audio.
//!
//! The combined peer is an A2DP sink plus either an HFP Hands-Free unit
//! (`a2dp-hf`) or an HFP Audio Gateway (`a2dp-ag`). Our side is always an A2DP
//! source, and its HFP role is the opposite one. The test streams media first,
//! suspends the AVDTP stream, opens the HFP SLC, runs the call, and exchanges
//! CVSD PCM in both directions where the peer supports it. It then proves that
//! the profiles really share the link by resuming A2DP and closing the HFP
//! session while media is flowing.
#![allow(dead_code)]

use std::os::unix::net::UnixStream;
use std::thread;
use std::time::{Duration as StdDuration, Instant as StdInstant};

use bt_classic_a2dp::{A2dpEvent, A2dpInput, A2dpSource, SourceConfig, SourceState};
use bt_classic_core::{
    DefaultStack, Event as CoreEvent, Instant, PsmPolicy, SdpConfig, ServiceRecord, StackConfig,
    sdp_records,
};
use bt_classic_hfp::hfp::{
    DefaultHfpAudioGateway, DefaultHfpHandsFree, HfpAction, HfpConfig, HfpEvent, HfpFacade,
};
use bt_classic_hfp::{AudioCodec, CallState, Error as HfpError, HfpInput};
use bt_classic_rfcomm::PSM as RFCOMM_PSM;
use bt_classic_tests::support::{
    a2dp as shared_a2dp, hfp as shared_hfp, pending::PendingSco, record::CoreRecord,
};

use super::a2dp;
use super::hfp::{
    AUDIO_BYTES, AUDIO_PACKETS, AUDIO_SAMPLES_PER_PACKET, HfpCapabilities, HfpCodec,
    SERVER_CHANNEL, audio_payload,
};
use super::interop::{
    Clock, HciLink, PEER_ADDR, Peer, PeerOptions, PeerOutcome, PeerRole, PeerScenario, PeerTuning,
    connect_encrypted,
};

/// A2DP packets produced before the profile switch. The peer uses the same
/// count for both its RTP validation and its HFP PCM sequence.
const A2DP_PACKETS: u32 = AUDIO_PACKETS;

const CONNECT_TIMEOUT: StdDuration = StdDuration::from_secs(25);
const EVENT_TIMEOUT: StdDuration = StdDuration::from_secs(25);
const FINISH_TIMEOUT: StdDuration = StdDuration::from_secs(40);
const PEER_DURATION: StdDuration = StdDuration::from_secs(60);

const AG_FEATURES: u16 = 0x01eb;
const WIDEBAND_AG_FEATURES: u16 = 0x0beb;
const HF_FEATURES: u16 = 0x0077;
const WIDEBAND_HF_FEATURES: u16 = 0x02f7;
const AG_VERSION: u16 = 0x0105;
const WIDEBAND_AG_VERSION: u16 = 0x0106;

static AG_HFP_RECORDS: [ServiceRecord; 1] =
    *bt_classic_hfp::hfp_audio_gateway_record!(SERVER_CHANNEL, AG_FEATURES, AG_VERSION);
static WIDEBAND_AG_HFP_RECORDS: [ServiceRecord; 1] = *bt_classic_hfp::hfp_audio_gateway_record!(
    SERVER_CHANNEL,
    WIDEBAND_AG_FEATURES,
    WIDEBAND_AG_VERSION
);
static HF_RECORDS: [ServiceRecord; 1] =
    *bt_classic_hfp::hfp_hands_free_record!(SERVER_CHANNEL, HF_FEATURES, AG_VERSION);
static WIDEBAND_HF_RECORDS: [ServiceRecord; 1] = *bt_classic_hfp::hfp_hands_free_record!(
    SERVER_CHANNEL,
    WIDEBAND_HF_FEATURES,
    WIDEBAND_AG_VERSION
);
static AG_DATABASE: &[ServiceRecord] =
    sdp_records![bt_classic_a2dp::sdp::AUDIO_SOURCE_RECORD, AG_HFP_RECORDS[0]];
static WIDEBAND_AG_DATABASE: &[ServiceRecord] = sdp_records![
    bt_classic_a2dp::sdp::AUDIO_SOURCE_RECORD,
    WIDEBAND_AG_HFP_RECORDS[0]
];
static HF_DATABASE: &[ServiceRecord] =
    sdp_records![bt_classic_a2dp::sdp::AUDIO_SOURCE_RECORD, HF_RECORDS[0]];
static WIDEBAND_HF_DATABASE: &[ServiceRecord] = sdp_records![
    bt_classic_a2dp::sdp::AUDIO_SOURCE_RECORD,
    WIDEBAND_HF_RECORDS[0]
];

fn stack_config(wideband: bool, local_audio_gateway: bool) -> StackConfig {
    let server = match (local_audio_gateway, wideband) {
        (true, true) => WIDEBAND_AG_DATABASE,
        (true, false) => AG_DATABASE,
        (false, true) => WIDEBAND_HF_DATABASE,
        (false, false) => HF_DATABASE,
    };
    StackConfig {
        accept_incoming_sco: true,
        sdp: SdpConfig {
            server: Some(server),
            ..SdpConfig::default()
        },
        ..StackConfig::default()
    }
}

/// The facade on our side of the switch. Both facades share `HfpAction`,
/// `HfpEvent`, and `HfpInput`, so the harness can drive either direction.
enum HfpEndpoint {
    Agent(DefaultHfpAudioGateway),
    HandsFree(DefaultHfpHandsFree),
}

impl HfpEndpoint {
    fn new(config: HfpConfig, audio_gateway: bool) -> Result<Self, HfpError> {
        if audio_gateway {
            Ok(Self::Agent(DefaultHfpAudioGateway::new(config)?))
        } else {
            Ok(Self::HandsFree(DefaultHfpHandsFree::new(config)?))
        }
    }

    fn connect(&mut self, now: Instant, addr: bt_classic_core::BdAddr) -> Result<(), HfpError> {
        match self {
            Self::Agent(agent) => agent.connect(now, addr),
            Self::HandsFree(hands_free) => hands_free.connect(now, addr),
        }
    }

    fn listen(&mut self, now: Instant) -> Result<(), HfpError> {
        match self {
            Self::Agent(agent) => agent.listen(now),
            Self::HandsFree(hands_free) => hands_free.listen(now),
        }
    }

    fn incoming_call(&mut self, now: Instant) -> Result<(), HfpError> {
        match self {
            Self::Agent(agent) => agent.incoming_call(now, None),
            Self::HandsFree(_) => Err(HfpError::UnexpectedState),
        }
    }

    fn answer(&mut self, now: Instant) -> Result<(), HfpError> {
        match self {
            Self::Agent(agent) => agent.answer(now),
            Self::HandsFree(hands_free) => hands_free.answer(now),
        }
    }

    fn hang_up(&mut self, now: Instant) -> Result<(), HfpError> {
        match self {
            Self::Agent(agent) => agent.hang_up(now),
            Self::HandsFree(hands_free) => hands_free.hang_up(now),
        }
    }

    fn disconnect(&mut self, now: Instant) -> Result<(), HfpError> {
        match self {
            Self::Agent(agent) => agent.disconnect(now),
            Self::HandsFree(hands_free) => hands_free.disconnect(now),
        }
    }

    fn set_speaker_gain(&mut self, now: Instant, gain: u8) -> Result<(), HfpError> {
        match self {
            Self::Agent(agent) => agent.set_speaker_gain(now, gain),
            Self::HandsFree(hands_free) => hands_free.set_speaker_gain(now, gain),
        }
    }

    fn set_microphone_gain(&mut self, now: Instant, gain: u8) -> Result<(), HfpError> {
        match self {
            Self::Agent(agent) => agent.set_microphone_gain(now, gain),
            Self::HandsFree(hands_free) => hands_free.set_microphone_gain(now, gain),
        }
    }

    fn handle_core_event(&mut self, now: Instant, input: HfpInput<'_>) -> Result<(), HfpError> {
        match self {
            Self::Agent(agent) => agent.handle_core_event(now, input),
            Self::HandsFree(hands_free) => hands_free.handle_core_event(now, input),
        }
    }

    fn poll_action(&mut self) -> Option<HfpAction<'_>> {
        match self {
            Self::Agent(agent) => agent.poll_action(),
            Self::HandsFree(hands_free) => hands_free.poll_action(),
        }
    }

    fn poll_event(&mut self) -> Option<HfpEvent> {
        match self {
            Self::Agent(agent) => agent.poll_event(),
            Self::HandsFree(hands_free) => hands_free.poll_event(),
        }
    }

    fn handle_timeout(&mut self, now: Instant) {
        match self {
            Self::Agent(agent) => agent.handle_timeout(now),
            Self::HandsFree(hands_free) => hands_free.handle_timeout(now),
        }
    }

    fn is_connected(&self) -> bool {
        match self {
            Self::Agent(agent) => agent.is_connected(),
            Self::HandsFree(hands_free) => hands_free.is_connected(),
        }
    }

    fn is_audio_active(&self) -> bool {
        match self {
            Self::Agent(agent) => agent.is_audio_active(),
            Self::HandsFree(hands_free) => hands_free.is_audio_active(),
        }
    }

    fn codec(&self) -> AudioCodec {
        match self {
            Self::Agent(agent) => agent.codec(),
            Self::HandsFree(hands_free) => hands_free.codec(),
        }
    }

    fn peer_features(&self) -> u32 {
        match self {
            Self::Agent(agent) => agent.peer_features(),
            Self::HandsFree(hands_free) => hands_free.peer_features(),
        }
    }

    fn write_pcm(&mut self, samples: &[i8]) -> Result<usize, HfpError> {
        match self {
            Self::Agent(agent) => agent.write_pcm(samples),
            Self::HandsFree(hands_free) => hands_free.write_pcm(samples),
        }
    }

    fn read_pcm(&mut self, out: &mut [i8]) -> usize {
        match self {
            Self::Agent(agent) => agent.read_pcm(out),
            Self::HandsFree(hands_free) => hands_free.read_pcm(out),
        }
    }

    fn buffered_samples(&self) -> usize {
        match self {
            Self::Agent(agent) => agent.buffered_samples(),
            Self::HandsFree(hands_free) => hands_free.buffered_samples(),
        }
    }

    fn state(&self) -> bt_classic_hfp::HfpState {
        match self {
            Self::Agent(agent) => agent.state(),
            Self::HandsFree(hands_free) => hands_free.state(),
        }
    }

    fn protocol_errors(&self) -> u32 {
        match self {
            Self::Agent(agent) => agent.protocol_errors(),
            Self::HandsFree(hands_free) => hands_free.protocol_errors(),
        }
    }
}

/// A live peer headset plus our A2DP source and HFP facade.
pub struct A2dpHfpHarness {
    peer: Peer,
    link: HciLink,
    clock: Clock,
    source: A2dpSource,
    hfp: HfpEndpoint,
    local_audio_gateway: bool,
    source_events: Vec<A2dpEvent>,
    hfp_events: Vec<HfpEvent>,
    pending_sco: PendingSco,
    phase: u32,
    codec: HfpCodec,
    capabilities: HfpCapabilities,
}

impl A2dpHfpHarness {
    /// Spawns the combined peer and establishes an A2DP stream.
    pub fn start(
        codec: HfpCodec,
        capabilities: HfpCapabilities,
        secure: bool,
        local_audio_gateway: bool,
    ) -> Result<Self, String> {
        let wideband = matches!(codec, HfpCodec::Msbc);
        let clock = Clock::new();
        let options = PeerOptions {
            role: if local_audio_gateway {
                PeerRole::A2dpHandsFree
            } else {
                PeerRole::A2dpAudioGateway
            },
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
        let mut link = HciLink::new(
            stream,
            DefaultStack::new(stack_config(wideband, local_audio_gateway)),
        )
        .map_err(|error| format!("wrap HCI socket: {error}"))?;
        link.stack.init(clock.now());
        a2dp::wait_initialized(&mut link, &clock, StdDuration::from_secs(10))?;
        link.stack
            .register_psm(RFCOMM_PSM, PsmPolicy::manual(672))
            .map_err(|error| format!("register the RFCOMM PSM: {error:?}"))?;

        peer.signal_rust_ready()
            .map_err(|error| format!("signal rust ready: {error}"))?;

        let mut source = A2dpSource::new(SourceConfig::default())
            .map_err(|error| format!("create source: {error:?}"))?;
        let config = if local_audio_gateway {
            HfpConfig::audio_gateway(SERVER_CHANNEL)
        } else {
            HfpConfig {
                server_channel: SERVER_CHANNEL,
                ..HfpConfig::hands_free()
            }
        }
        .with_wideband(wideband);
        let mut hfp = HfpEndpoint::new(config, local_audio_gateway)
            .map_err(|error| format!("create the HFP endpoint: {error:?}"))?;

        let handle = if secure {
            connect_encrypted(&mut link, &clock, PEER_ADDR, StdDuration::from_secs(10))?
        } else {
            a2dp::page_peer(&mut link, &clock, StdDuration::from_secs(10))?
        };
        let now = clock.now();
        source
            .handle_core_event(
                now,
                A2dpInput::Connected {
                    handle,
                    addr: PEER_ADDR,
                },
            )
            .map_err(|error| format!("deliver connected event to the source: {error:?}"))?;
        source
            .connect(now, PEER_ADDR)
            .map_err(|error| format!("start the A2DP source: {error:?}"))?;
        hfp.handle_core_event(
            now,
            HfpInput::Connected {
                handle,
                addr: PEER_ADDR,
            },
        )
        .map_err(|error| format!("deliver connected event to the HFP endpoint: {error:?}"))?;
        if local_audio_gateway {
            // The peer Hands-Free unit opens the SLC once A2DP is suspended.
            hfp.listen(now)
                .map_err(|error| format!("start the HFP Audio Gateway: {error:?}"))?;
        }

        let mut harness = Self {
            peer,
            link,
            clock,
            source,
            hfp,
            local_audio_gateway,
            source_events: Vec::new(),
            hfp_events: Vec::new(),
            pending_sco: PendingSco::new(false),
            phase: 0,
            codec,
            capabilities,
        };
        harness.wait_source_state(SourceState::Streaming, StdDuration::from_secs(15))?;
        Ok(harness)
    }

    /// Services the link, both profiles, and their deferred operations.
    pub fn pump(&mut self) -> Result<(), String> {
        let now = self.clock.now();
        let Self {
            link,
            source,
            hfp,
            source_events,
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
                    source.handle_core_event(now, input).map_err(|error| {
                        format!("the A2DP source rejected a core event: {error:?}")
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

        apply_actions(link, now, source, hfp, pending_sco)?;
        source.handle_timeout(now);
        hfp.handle_timeout(now);
        apply_actions(link, now, source, hfp, pending_sco)?;

        link.pending
            .retry(&mut link.stack, now)
            .map_err(|error| format!("retry deferred L2CAP operations: {error}"))?;
        pending_sco
            .retry(&mut link.stack)
            .map_err(|error| format!("retry deferred SCO sends: {error}"))?;

        while let Some(event) = source.poll_event() {
            match event {
                A2dpEvent::Error(error) => {
                    return Err(format!("the A2DP source reported an error: {error:?}"));
                }
                other => source_events.push(other),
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

    /// Produces `packets` RTP media packets on the A2DP stream.
    pub fn stream_a2dp(&mut self, packets: u32) -> Result<(), String> {
        let deadline = StdInstant::now() + StdDuration::from_secs(20);
        let mut produced = 0;
        while produced < packets {
            self.pump()?;
            a2dp::fill_pcm(&mut self.source, &mut self.phase);
            if a2dp::send_media(&mut self.link, &mut self.source)? {
                produced += 1;
            }
            if self.link.is_closed() {
                return Err("the peer closed the transport during A2DP streaming".into());
            }
            if StdInstant::now() >= deadline {
                return Err(format!(
                    "the source produced {produced} of {packets} media packets"
                ));
            }
            thread::sleep(StdDuration::from_millis(1));
        }
        // Let the last packets reach the peer before switching profiles.
        self.drain(StdDuration::from_millis(500))
    }

    /// Suspends the A2DP stream, as a phone does when a call takes over.
    pub fn suspend_a2dp(&mut self) -> Result<(), String> {
        let now = self.clock.now();
        self.source
            .suspend(now)
            .map_err(|error| format!("cannot suspend the A2DP stream: {error:?}"))?;
        self.wait_source_state(SourceState::Suspended, StdDuration::from_secs(10))
    }

    /// Resumes the suspended A2DP stream.
    pub fn resume_a2dp(&mut self) -> Result<(), String> {
        let now = self.clock.now();
        self.source
            .resume(now)
            .map_err(|error| format!("cannot resume the A2DP stream: {error:?}"))?;
        self.wait_source_state(SourceState::Streaming, StdDuration::from_secs(10))
    }

    /// Opens the HFP service-level connection from our side.
    pub fn start_hfp_slc(&mut self) -> Result<(), String> {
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

    /// Starts the call in whichever direction our side owns, then waits for
    /// SCO audio.
    pub fn start_call(&mut self) -> Result<(), String> {
        // Let the peer finish its optional post-SLC commands before the first
        // unsolicited call notification or our first AT command.
        self.drain(StdDuration::from_millis(500))?;

        let expected = expected_codec(self.codec);
        if self.local_audio_gateway {
            let now = self.clock.now();
            self.hfp
                .incoming_call(now)
                .map_err(|error| format!("cannot announce an incoming call: {error:?}"))?;
            self.wait_for_event(EVENT_TIMEOUT, |event| {
                matches!(
                    event,
                    HfpEvent::CallState {
                        state: CallState::Active,
                        ..
                    }
                )
            })?;
            self.set_gains()?;
        } else {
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
        }

        self.wait_for_event(EVENT_TIMEOUT, |event| {
            matches!(
                event,
                HfpEvent::AudioConnected { codec: seen, .. } if *seen == expected
            )
        })?;
        if !self.local_audio_gateway {
            self.wait_for_event(EVENT_TIMEOUT, |event| {
                matches!(
                    event,
                    HfpEvent::CallState {
                        state: CallState::Active,
                        ..
                    }
                )
            })?;
        }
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

        let received = self.read_pcm(AUDIO_BYTES)?;
        if received != payload {
            return Err("the peer PCM sequence did not match".into());
        }
        Ok(())
    }

    /// Hangs up the HFP call and waits for SCO audio to stop.
    pub fn hang_up_hfp(&mut self) -> Result<(), String> {
        let now = self.clock.now();
        self.hfp
            .hang_up(now)
            .map_err(|error| format!("cannot hang up: {error:?}"))?;
        self.wait_for_event(EVENT_TIMEOUT, |event| {
            matches!(event, HfpEvent::AudioDisconnected { .. })
        })
    }

    /// Closes the HFP service-level connection, leaving the ACL link up.
    pub fn close_hfp(&mut self) -> Result<(), String> {
        let now = self.clock.now();
        self.hfp
            .disconnect(now)
            .map_err(|error| format!("cannot disconnect the HFP session: {error:?}"))?;
        self.wait_for_event(EVENT_TIMEOUT, |event| {
            matches!(event, HfpEvent::Disconnected { .. })
        })
    }

    /// Returns the recorded A2DP events.
    pub fn source_events(&self) -> &[A2dpEvent] {
        &self.source_events
    }

    /// Returns the recorded HFP events.
    pub fn hfp_events(&self) -> &[HfpEvent] {
        &self.hfp_events
    }

    /// Returns whether the A2DP source is streaming.
    pub fn is_streaming(&self) -> bool {
        self.source.state() == SourceState::Streaming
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

    fn wait_source_state(
        &mut self,
        desired: SourceState,
        timeout: StdDuration,
    ) -> Result<(), String> {
        self.wait_until(timeout, |harness| harness.source.state() == desired)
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
                    "timed out after {timeout:?}; source state {:?}; HFP events {:?}; \
                     peer log:\n{}",
                    self.source.state(),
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

    fn read_pcm(&mut self, expected: usize) -> Result<Vec<i8>, String> {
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
    source: &mut A2dpSource,
    hfp: &mut HfpEndpoint,
    pending_sco: &mut PendingSco,
) -> Result<(), String> {
    while let Some(action) = source.poll_action() {
        link.apply(now, action)?;
    }
    while let Some(action) = hfp.poll_action() {
        shared_hfp::apply_action(&mut link.stack, now, action, &mut link.pending, pending_sco)?;
    }
    Ok(())
}

fn expected_codec(codec: HfpCodec) -> AudioCodec {
    match codec {
        HfpCodec::Cvsd => AudioCodec::Cvsd,
        HfpCodec::Msbc => AudioCodec::Msbc,
    }
}

fn codec_name(codec: HfpCodec) -> &'static str {
    match codec {
        HfpCodec::Cvsd => "cvsd",
        HfpCodec::Msbc => "msbc",
    }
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
    if outcome.text("configured_codec") != Some("sbc") {
        return Err(format!(
            "the peer configured {:?} instead of SBC",
            outcome.text("configured_codec")
        ));
    }
    let received = outcome.u32("rtp_packets")?;
    if received < A2DP_PACKETS {
        return Err(format!(
            "the peer received {received} of {A2DP_PACKETS} A2DP packets"
        ));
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
    if outcome.text("hfp_codec") != Some(codec_name(codec)) {
        return Err(format!(
            "the peer negotiated {:?} instead of {}",
            outcome.text("hfp_codec"),
            codec_name(codec)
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

/// Runs the full A2DP-to-HFP switch with our side as the Audio Gateway.
pub fn audio_gateway_switches_from_a2dp_to_hfp(
    codec: HfpCodec,
    capabilities: HfpCapabilities,
    secure: bool,
) -> Result<(), String> {
    run_switch(codec, capabilities, secure, true)
}

/// Runs the full A2DP-to-HFP switch with the peer as the Audio Gateway.
pub fn hands_free_switches_from_a2dp_to_hfp(
    codec: HfpCodec,
    capabilities: HfpCapabilities,
    secure: bool,
) -> Result<(), String> {
    run_switch(codec, capabilities, secure, false)
}

fn run_switch(
    codec: HfpCodec,
    capabilities: HfpCapabilities,
    secure: bool,
    local_audio_gateway: bool,
) -> Result<(), String> {
    let mut harness = A2dpHfpHarness::start(codec, capabilities, secure, local_audio_gateway)?;
    harness.stream_a2dp(A2DP_PACKETS)?;
    harness.suspend_a2dp()?;
    if harness.is_streaming() {
        return Err("the A2DP stream stayed active after the switch".into());
    }

    harness.start_hfp_slc()?;
    harness.start_call()?;
    if !harness
        .source_events()
        .iter()
        .any(|event| matches!(event, A2dpEvent::Streaming { .. }))
    {
        return Err("the A2DP source never reported streaming".into());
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

    // Prove the switch is clean: the call ends, A2DP resumes, and the HFP SLC
    // can be closed while the media stream is running again.
    harness.hang_up_hfp()?;
    harness.resume_a2dp()?;
    harness.stream_a2dp(2)?;
    harness.close_hfp()?;
    if harness.link.is_closed() {
        return Err("the link closed with the HFP session".into());
    }
    harness.finish()
}
