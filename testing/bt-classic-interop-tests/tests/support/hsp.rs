//! Shared harness for the live HSP interoperability tests.
//!
//! Each test spawns a peer that acts as an HSP Audio Gateway or Headset, drives
//! one of our [`HspHeadset`] or [`HspAudioGateway`] facades over a real HCI
//! link, and exercises SDP discovery, RFCOMM service-level setup, the AT
//! command exchange, and SCO audio setup/teardown.
//!
//! The peer-independent bodies live here so any peer suite that implements HSP
//! can assert the same Rust-side behavior. BTstack is currently the only live
//! peer with a native HSP implementation; it routes raw SCO payloads over HCI,
//! so the tests exchange the deterministic PCM sequence in both directions.
#![allow(dead_code)]

use std::os::unix::net::UnixStream;
use std::thread;
use std::time::{Duration as StdDuration, Instant as StdInstant};

use bt_classic_core::{
    BdAddr, ConnHandle, DefaultStack, Event as CoreEvent, Instant, PsmPolicy, ScanEnable,
    SdpConfig, StackConfig,
};
use bt_classic_hfp::Error as HspError;
use bt_classic_hfp::hsp::{
    DefaultHspAudioGateway, DefaultHspHeadset, HspAudioGateway, HspConfig, HspEvent, HspFacade,
    HspHeadset, HspRole,
};
use bt_classic_rfcomm::PSM;
use bt_classic_tests::support::{hsp as shared_hsp, pending::PendingSco, record::CoreRecord};

use super::interop::{
    Clock, HciLink, PEER_ADDR, Peer, PeerOptions, PeerOutcome, PeerRole, PeerScenario,
};

/// The RFCOMM server channel an HSP Audio Gateway listens on.
pub const SERVER_CHANNEL: u8 = 3;

/// The number of SCO packets each side sends in a session.
pub const AUDIO_PACKETS: u32 = 8;

/// Samples carried by one SCO packet.
pub const AUDIO_SAMPLES_PER_PACKET: usize = 60;

/// Total PCM bytes exchanged in each direction.
pub const AUDIO_BYTES: usize = AUDIO_PACKETS as usize * AUDIO_SAMPLES_PER_PACKET;

const CONNECT_TIMEOUT: StdDuration = StdDuration::from_secs(25);
const EVENT_TIMEOUT: StdDuration = StdDuration::from_secs(25);
const FINISH_TIMEOUT: StdDuration = StdDuration::from_secs(40);
const PEER_DURATION: StdDuration = StdDuration::from_secs(60);

/// What a peer can do beyond the mandatory HSP control plane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HspCapabilities {
    /// The peer Audio Gateway advertises `RemoteAudioVolumeControl`.
    pub peer_volume_control: bool,
    /// The peer can exchange SCO payload bytes with us.
    pub audio_data: bool,
}

/// The deterministic PCM sequence both sides exchange.
pub fn audio_payload() -> Vec<i8> {
    (0..AUDIO_BYTES)
        .map(|index| ((index * 3) & 0xff) as i8)
        .collect()
}

/// Role-specific operations exposed by both facades.
trait HspDevice: HspFacade {
    fn connect_to(&mut self, now: Instant, addr: BdAddr) -> Result<(), HspError>;
    fn start_listening(&mut self, now: Instant) -> Result<(), HspError>;
    fn ring(&mut self, now: Instant) -> Result<(), HspError>;
    fn answer(&mut self, now: Instant) -> Result<(), HspError>;
    fn hang_up(&mut self, now: Instant) -> Result<(), HspError>;
    fn press_button(&mut self, now: Instant, duration: u8) -> Result<(), HspError>;
    fn set_speaker_gain(&mut self, now: Instant, gain: u8) -> Result<(), HspError>;
    fn set_microphone_gain(&mut self, now: Instant, gain: u8) -> Result<(), HspError>;
    fn peer_volume_control(&self) -> Option<bool>;
}

impl HspDevice for DefaultHspHeadset {
    fn connect_to(&mut self, now: Instant, addr: BdAddr) -> Result<(), HspError> {
        self.connect(now, addr)
    }

    fn start_listening(&mut self, _now: Instant) -> Result<(), HspError> {
        Err(HspError::UnexpectedState)
    }

    fn ring(&mut self, _now: Instant) -> Result<(), HspError> {
        Err(HspError::UnexpectedState)
    }

    fn answer(&mut self, now: Instant) -> Result<(), HspError> {
        HspHeadset::answer(self, now)
    }

    fn hang_up(&mut self, now: Instant) -> Result<(), HspError> {
        HspHeadset::hang_up(self, now)
    }

    fn press_button(&mut self, now: Instant, duration: u8) -> Result<(), HspError> {
        self.press_button(now, duration)
    }

    fn set_speaker_gain(&mut self, now: Instant, gain: u8) -> Result<(), HspError> {
        self.set_speaker_gain(now, gain)
    }

    fn set_microphone_gain(&mut self, now: Instant, gain: u8) -> Result<(), HspError> {
        self.set_microphone_gain(now, gain)
    }

    fn peer_volume_control(&self) -> Option<bool> {
        HspHeadset::peer_volume_control(self)
    }
}

impl HspDevice for DefaultHspAudioGateway {
    fn connect_to(&mut self, _now: Instant, _addr: BdAddr) -> Result<(), HspError> {
        Err(HspError::UnexpectedState)
    }

    fn start_listening(&mut self, now: Instant) -> Result<(), HspError> {
        self.listen(now)
    }

    fn ring(&mut self, now: Instant) -> Result<(), HspError> {
        HspAudioGateway::ring(self, now)
    }

    fn answer(&mut self, now: Instant) -> Result<(), HspError> {
        HspAudioGateway::answer(self, now)
    }

    fn hang_up(&mut self, now: Instant) -> Result<(), HspError> {
        HspAudioGateway::hang_up(self, now)
    }

    fn press_button(&mut self, _now: Instant, _duration: u8) -> Result<(), HspError> {
        Err(HspError::UnexpectedState)
    }

    fn set_speaker_gain(&mut self, now: Instant, gain: u8) -> Result<(), HspError> {
        self.set_speaker_gain(now, gain)
    }

    fn set_microphone_gain(&mut self, now: Instant, gain: u8) -> Result<(), HspError> {
        self.set_microphone_gain(now, gain)
    }

    fn peer_volume_control(&self) -> Option<bool> {
        None
    }
}

/// A spawned HSP peer together with our facade and HCI link.
pub struct HspHarness {
    peer: Peer,
    link: HciLink,
    clock: Clock,
    device: Box<dyn HspDevice>,
    role: HspRole,
    events: Vec<HspEvent>,
    pending_sco: PendingSco,
    handle: Option<ConnHandle>,
}

impl HspHarness {
    /// Spawns a peer, brings up the HCI link, and starts the HSP session.
    pub fn start(role: HspRole) -> Result<Self, String> {
        let peer_role = match role {
            HspRole::Headset => PeerRole::HspAudioGateway,
            HspRole::AudioGateway => PeerRole::HspHeadset,
        };

        let clock = Clock::new();
        let mut peer = Peer::spawn(PeerOptions {
            role: peer_role,
            scenario: PeerScenario::HspSession,
            packets: AUDIO_PACKETS,
            duration: PEER_DURATION,
            wideband: false,
            acl_mtu: None,
            tuning: super::interop::PeerTuning::default(),
        })
        .map_err(|error| format!("spawn peer: {error}"))?;
        peer.wait_ready(StdDuration::from_secs(20))?;

        let stream = UnixStream::connect(peer.socket_path())
            .map_err(|error| format!("connect to peer HCI socket: {error}"))?;
        let mut link = HciLink::new(stream, DefaultStack::new(stack_config(role)))
            .map_err(|error| format!("wrap HCI socket: {error}"))?;
        link.stack.init(clock.now());
        wait_initialized(&mut link, &clock)?;
        link.stack
            .register_psm(PSM, PsmPolicy::manual(672))
            .map_err(|error| format!("register the RFCOMM PSM: {error:?}"))?;

        let device: Box<dyn HspDevice> = match role {
            HspRole::Headset => Box::new(
                DefaultHspHeadset::new(HspConfig::headset())
                    .map_err(|error| format!("create the HSP headset: {error:?}"))?,
            ),
            HspRole::AudioGateway => Box::new(
                DefaultHspAudioGateway::new(HspConfig::audio_gateway(SERVER_CHANNEL))
                    .map_err(|error| format!("create the HSP Audio Gateway: {error:?}"))?,
            ),
        };

        let mut harness = Self {
            peer,
            link,
            clock,
            device,
            role,
            events: Vec::new(),
            pending_sco: PendingSco::new(false),
            handle: None,
        };

        harness
            .peer
            .signal_rust_ready()
            .map_err(|error| format!("signal rust ready: {error}"))?;

        match role {
            HspRole::Headset => {
                let now = harness.clock.now();
                harness
                    .device
                    .connect_to(now, PEER_ADDR)
                    .map_err(|error| format!("cannot start HSP discovery: {error:?}"))?;
                harness
                    .link
                    .stack
                    .connect(now, PEER_ADDR)
                    .map_err(|error| format!("cannot page the peer: {error:?}"))?;
            }
            HspRole::AudioGateway => {
                let now = harness.clock.now();
                harness
                    .device
                    .start_listening(now)
                    .map_err(|error| format!("cannot start HSP listening: {error:?}"))?;
            }
        }

        Ok(harness)
    }

    /// The current time used by the profile.
    pub fn now(&self) -> Instant {
        self.clock.now()
    }

    /// Returns every application event observed so far.
    pub fn events(&self) -> &[HspEvent] {
        &self.events
    }

    /// Returns the ACL connection handle, once known.
    pub const fn handle(&self) -> Option<ConnHandle> {
        self.handle
    }

    /// Returns the current profile state.
    pub fn state(&self) -> bt_classic_hfp::HspState {
        self.device.state()
    }

    /// Waits for the RFCOMM service-level connection.
    pub fn wait_for_slc(&mut self) -> Result<(), String> {
        self.wait_for_event(CONNECT_TIMEOUT, |event| {
            matches!(event, HspEvent::ServiceLevelConnection { .. })
        })?;
        if !self.device.is_connected() {
            return Err("the profile did not report a connected session".into());
        }
        Ok(())
    }

    /// Waits for an application event matching `predicate`.
    pub fn wait_for_event<F>(
        &mut self,
        timeout: StdDuration,
        mut predicate: F,
    ) -> Result<(), String>
    where
        F: FnMut(&HspEvent) -> bool,
    {
        let deadline = StdInstant::now() + timeout;
        loop {
            self.pump()?;
            if self.events.iter().any(&mut predicate) {
                return Ok(());
            }
            if self.link.is_closed() {
                let details = self.peer_details();
                let log = self.peer.log_tail();
                return Err(format!(
                    "the peer closed the transport; {details}; peer log:\n{log}"
                ));
            }
            if StdInstant::now() >= deadline {
                let state = self.state();
                let events = self.events.clone();
                let details = self.peer_details();
                let log = self.peer.log_tail();
                return Err(format!(
                    "timed out waiting for an HSP event after {timeout:?}; \
                     state {state:?}, events {events:?}; {details}; peer log:\n{log}"
                ));
            }
            thread::sleep(StdDuration::from_millis(1));
        }
    }

    /// Writes a complete PCM buffer to the profile.
    pub fn write_pcm(&mut self, samples: &[i8]) -> Result<(), String> {
        let mut offset = 0;
        let deadline = StdInstant::now() + EVENT_TIMEOUT;
        while offset < samples.len() {
            let written = self
                .device
                .write_pcm(&samples[offset..])
                .map_err(|error| format!("cannot write PCM: {error:?}"))?;
            offset += written;
            if offset == samples.len() {
                break;
            }
            if StdInstant::now() >= deadline {
                return Err(format!(
                    "the PCM ring did not drain ({} of {} samples buffered)",
                    self.device.buffered_samples(),
                    samples.len()
                ));
            }
            self.pump()?;
        }
        Ok(())
    }

    /// Waits until the profile has transmitted all buffered PCM.
    pub fn wait_for_tx_drained(&mut self) -> Result<(), String> {
        self.wait_until(EVENT_TIMEOUT, |harness| {
            harness.device.buffered_samples() == 0
        })
    }

    /// Reads at least `expected` received PCM samples.
    pub fn read_pcm(&mut self, expected: usize) -> Result<Vec<i8>, String> {
        let deadline = StdInstant::now() + EVENT_TIMEOUT;
        let mut received = Vec::new();
        let mut buffer = [0i8; 256];
        loop {
            self.pump()?;
            loop {
                let read = self.device.read_pcm(&mut buffer);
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
                    "received {} of {expected} PCM samples; state {:?}; peer log:\n{}",
                    received.len(),
                    self.state(),
                    self.peer.log_tail()
                ));
            }
            thread::sleep(StdDuration::from_millis(1));
        }
    }

    /// Waits for the peer to exit while still servicing the HCI link.
    pub fn finish(&mut self) -> Result<PeerOutcome, String> {
        let deadline = StdInstant::now() + FINISH_TIMEOUT;
        loop {
            if let Err(error) = self.pump() {
                if let Some(outcome) = self.peer.try_finish()? {
                    return Ok(outcome);
                }
                return Err(error);
            }
            if let Some(outcome) = self.peer.try_finish()? {
                return Ok(outcome);
            }
            if StdInstant::now() >= deadline {
                return Err(format!(
                    "the peer did not exit; state {:?}; peer log:\n{}",
                    self.state(),
                    self.peer.log_tail()
                ));
            }
            thread::sleep(StdDuration::from_millis(5));
        }
    }

    /// Services the link for one iteration.
    pub fn pump(&mut self) -> Result<(), String> {
        let now = self.clock.now();
        let Self {
            link,
            device,
            events,
            pending_sco,
            handle,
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
                CoreEvent::Connected {
                    handle: connection, ..
                } => {
                    *handle = Some(*connection);
                }
                _ => {}
            }
            if let Some(record) = CoreRecord::from_core(event) {
                if let Some(input) = shared_hsp::input(&record) {
                    device.handle_core_event(now, input).map_err(|error| {
                        format!("the HSP profile rejected a core event: {error:?}")
                    })?;
                }
            }
            Ok(())
        })?;
        if let Some(error) = failure {
            return Err(error);
        }

        link.pending.retry(&mut link.stack, now)?;
        pending_sco.retry(&mut link.stack)?;
        apply_actions(link, device, now, pending_sco)?;
        device.handle_timeout(now);
        link.pending.retry(&mut link.stack, now)?;
        pending_sco.retry(&mut link.stack)?;
        apply_actions(link, device, now, pending_sco)?;

        while let Some(event) = device.poll_event() {
            if let HspEvent::Error(error) = event {
                events.push(event);
                return Err(format!("the HSP profile reported an error: {error:?}"));
            }
            events.push(event);
        }
        Ok(())
    }

    fn peer_details(&mut self) -> String {
        match self.peer.finish(StdDuration::from_secs(5)) {
            Ok(outcome) => format!("peer result: {:?}", outcome.fields),
            Err(_) => "peer result unavailable".to_string(),
        }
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
                let details = self.peer_details();
                let log = self.peer.log_tail();
                return Err(format!(
                    "the peer closed the transport; {details}; peer log:\n{log}"
                ));
            }
            if StdInstant::now() >= deadline {
                let state = self.state();
                let details = self.peer_details();
                let log = self.peer.log_tail();
                return Err(format!(
                    "timed out after {timeout:?}; state {state:?}; {details}; \
                     peer log:\n{log}"
                ));
            }
            thread::sleep(StdDuration::from_millis(1));
        }
    }
}

fn stack_config(role: HspRole) -> StackConfig {
    let (scan_enable, auto_accept_connections, server): (
        ScanEnable,
        bool,
        Option<&'static [bt_classic_core::ServiceRecord]>,
    ) = match role {
        HspRole::Headset => (ScanEnable::None, false, None),
        HspRole::AudioGateway => (
            ScanEnable::Page,
            true,
            Some(bt_classic_hfp::hsp_records!(SERVER_CHANNEL)),
        ),
    };
    StackConfig {
        // Both roles receive an SCO request: the Audio Gateway initiates it in
        // the usual HSP flow, while a Headset must accept it. The profile
        // applies its own `accept_sco` policy once the core forwards it.
        accept_incoming_sco: true,
        scan_enable,
        auto_accept_connections,
        sdp: SdpConfig {
            server,
            ..SdpConfig::default()
        },
        ..StackConfig::default()
    }
}

fn wait_initialized(link: &mut HciLink, clock: &Clock) -> Result<(), String> {
    let deadline = StdInstant::now() + StdDuration::from_secs(10);
    while StdInstant::now() < deadline {
        let now = clock.now();
        link.service(now, |_, _| Ok(()))?;
        if link.stack.is_initialized() {
            return Ok(());
        }
        if link.is_closed() {
            return Err("the peer closed the transport during initialization".into());
        }
    }
    Err(format!(
        "the stack did not initialize; stage {:?}",
        link.stack.init_stage()
    ))
}

fn apply_actions(
    link: &mut HciLink,
    device: &mut Box<dyn HspDevice>,
    now: Instant,
    pending_sco: &mut PendingSco,
) -> Result<(), String> {
    while let Some(action) = device.poll_action() {
        shared_hsp::apply_action(&mut link.stack, now, action, &mut link.pending, pending_sco)?;
    }
    Ok(())
}

fn assert_peer(outcome: &PeerOutcome, capabilities: HspCapabilities) -> Result<(), String> {
    outcome.require_success()?;

    for (field, description) in [
        ("hsp_slc", "the service-level connection"),
        ("hsp_ring", "RING"),
        ("hsp_button", "the button press"),
        ("hsp_volume", "gain changes"),
        ("hsp_audio", "SCO audio"),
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
    if !outcome.bool("hsp_valid")? {
        return Err(format!(
            "the peer rejected the session: {:?}",
            outcome.text("error")
        ));
    }
    if capabilities.audio_data {
        let expected = AUDIO_BYTES as u32;
        let received = outcome.u32("hsp_audio_rx")?;
        if received < expected.saturating_sub(AUDIO_SAMPLES_PER_PACKET as u32) {
            return Err(format!(
                "the peer received {received} of {expected} PCM bytes"
            ));
        }
        let sent = outcome.u32("hsp_audio_tx")?;
        if sent != expected {
            return Err(format!("the peer sent {sent} of {expected} PCM bytes"));
        }
        if !outcome.bool("hsp_audio_valid")? {
            return Err("the peer rejected the PCM sequence".into());
        }
    }
    Ok(())
}

/// Runs our Headset against a peer Audio Gateway.
pub fn headset_connects_to_a_peer_audio_gateway(
    capabilities: HspCapabilities,
) -> Result<(), String> {
    let mut harness = HspHarness::start(HspRole::Headset)?;
    harness.wait_for_slc()?;

    if harness.device.peer_volume_control() != Some(capabilities.peer_volume_control) {
        return Err(format!(
            "the peer volume-control attribute was {:?}, expected {:?}",
            harness.device.peer_volume_control(),
            Some(capabilities.peer_volume_control)
        ));
    }

    harness.wait_for_event(EVENT_TIMEOUT, |event| {
        matches!(event, HspEvent::Ring { .. })
    })?;

    let now = harness.now();
    harness
        .device
        .set_speaker_gain(now, 5)
        .map_err(|error| format!("cannot set the speaker gain: {error:?}"))?;
    let now = harness.now();
    harness
        .device
        .set_microphone_gain(now, 12)
        .map_err(|error| format!("cannot set the microphone gain: {error:?}"))?;
    let now = harness.now();
    harness
        .device
        .press_button(now, 200)
        .map_err(|error| format!("cannot press the answer button: {error:?}"))?;

    harness.wait_for_event(EVENT_TIMEOUT, |event| {
        matches!(event, HspEvent::Volume { .. })
    })?;
    harness.wait_for_event(EVENT_TIMEOUT, |event| {
        matches!(event, HspEvent::AudioConnected { .. })
    })?;

    if capabilities.audio_data {
        let payload = audio_payload();
        harness.write_pcm(&payload)?;
        harness.wait_for_tx_drained()?;
        let received = harness.read_pcm(AUDIO_BYTES)?;
        if received != payload {
            return Err("the peer PCM sequence did not match".into());
        }
    }

    let now = harness.now();
    harness
        .device
        .hang_up(now)
        .map_err(|error| format!("cannot hang up: {error:?}"))?;
    harness.wait_for_event(EVENT_TIMEOUT, |event| {
        matches!(event, HspEvent::AudioDisconnected { .. })
    })?;

    let now = harness.now();
    harness
        .device
        .disconnect(now)
        .map_err(|error| format!("cannot disconnect the HSP session: {error:?}"))?;
    harness.wait_for_event(EVENT_TIMEOUT, |event| {
        matches!(event, HspEvent::Disconnected { .. })
    })?;

    if harness.device.protocol_errors() != 0 {
        return Err(format!(
            "the profile rejected {} AT lines",
            harness.device.protocol_errors()
        ));
    }

    let outcome = harness.finish()?;
    assert_peer(&outcome, capabilities)
}

/// Runs our Audio Gateway against a peer Headset.
pub fn audio_gateway_accepts_a_peer_headset(capabilities: HspCapabilities) -> Result<(), String> {
    let mut harness = HspHarness::start(HspRole::AudioGateway)?;
    harness.wait_for_slc()?;

    let now = harness.now();
    harness
        .device
        .ring(now)
        .map_err(|error| format!("cannot ring the headset: {error:?}"))?;

    // Wait for the peer to answer before changing the gains. Some HSP peer
    // parsers (notably BTstack's) accept a single AT line per RFCOMM packet,
    // and the profile may coalesce back-to-back lines into one frame.
    harness.wait_for_event(EVENT_TIMEOUT, |event| {
        matches!(event, HspEvent::ButtonPressed { duration: 200, .. })
    })?;
    let now = harness.now();
    harness
        .device
        .set_speaker_gain(now, 7)
        .map_err(|error| format!("cannot set the speaker gain: {error:?}"))?;
    harness.pump()?;
    let now = harness.now();
    harness
        .device
        .set_microphone_gain(now, 7)
        .map_err(|error| format!("cannot set the microphone gain: {error:?}"))?;
    harness.pump()?;

    harness.wait_for_event(EVENT_TIMEOUT, |event| {
        matches!(event, HspEvent::Volume { .. })
    })?;

    let now = harness.now();
    harness
        .device
        .answer(now)
        .map_err(|error| format!("cannot answer the call: {error:?}"))?;
    harness.wait_for_event(EVENT_TIMEOUT, |event| {
        matches!(event, HspEvent::AudioConnected { .. })
    })?;

    if capabilities.audio_data {
        let payload = audio_payload();
        harness.write_pcm(&payload)?;
        harness.wait_for_tx_drained()?;
        let received = harness.read_pcm(AUDIO_BYTES)?;
        if received != payload {
            return Err("the peer PCM sequence did not match".into());
        }
    }

    let now = harness.now();
    harness
        .device
        .hang_up(now)
        .map_err(|error| format!("cannot hang up: {error:?}"))?;
    harness.wait_for_event(EVENT_TIMEOUT, |event| {
        matches!(event, HspEvent::AudioDisconnected { .. })
    })?;

    let now = harness.now();
    harness
        .device
        .disconnect(now)
        .map_err(|error| format!("cannot disconnect the HSP session: {error:?}"))?;
    harness.wait_for_event(EVENT_TIMEOUT, |event| {
        matches!(event, HspEvent::Disconnected { .. })
    })?;

    if harness.device.protocol_errors() != 0 {
        return Err(format!(
            "the profile rejected {} AT lines",
            harness.device.protocol_errors()
        ));
    }

    let outcome = harness.finish()?;
    assert_peer(&outcome, capabilities)
}
