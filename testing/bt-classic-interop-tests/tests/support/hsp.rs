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

use std::ops::{Deref, DerefMut};

use bt_classic_core::{HostConfig, ScanEnable, SdpConfig, ServiceSet, sdp_services_from_records};
use bt_classic_hsp::Error as HspError;
use bt_classic_hsp::ServerChannel;
use bt_classic_hsp::{
    DefaultHspAudioGateway, DefaultHspHeadset, HspAudioGateway, HspConfig, HspEvent, HspFacade,
    HspHeadset, HspRole,
};
use bt_classic_tests::support::{
    hsp as shared_hsp, pcm as shared_pcm, pending::PendingSco, record::CoreRecord,
};
use bt_core::{BdAddr, Instant};

pub use super::audio::{
    AUDIO_BYTES, AUDIO_PACKET_BYTES, AUDIO_PACKETS, AUDIO_SAMPLES, audio_payload,
};
use super::interop::{HciLink, PEER_ADDR, PeerOutcome, PeerRole, PeerScenario, PeerTuning};
use super::live_audio::{CONNECT_TIMEOUT, EVENT_TIMEOUT, LiveAudioDevice, LiveAudioSession};

/// The RFCOMM server channel an HSP Audio Gateway listens on.
pub const SERVER_CHANNEL: u8 = 3;

fn channel(raw: u8) -> ServerChannel {
    ServerChannel::new(raw).unwrap()
}

/// What a peer can do beyond the mandatory HSP control plane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HspCapabilities {
    /// The peer Audio Gateway advertises `RemoteAudioVolumeControl`.
    pub peer_volume_control: bool,
    /// The peer can exchange SCO payload bytes with us.
    pub audio_data: bool,
}

/// Role-specific operations exposed by both facades.
pub trait HspDevice: HspFacade {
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

impl HspDevice for DefaultHspHeadset<'static> {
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

impl HspDevice for DefaultHspAudioGateway<'static> {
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
    session: LiveAudioSession<Box<dyn HspDevice>>,
    role: HspRole,
}

impl HspHarness {
    /// Spawns a peer, brings up the HCI link, and starts the HSP session.
    pub fn start(role: HspRole) -> Result<Self, String> {
        let peer_role = match role {
            HspRole::Headset => PeerRole::HspAudioGateway,
            HspRole::AudioGateway => PeerRole::HspHeadset,
        };
        let device: Box<dyn HspDevice> = match role {
            HspRole::Headset => Box::new(
                DefaultHspHeadset::new(HspConfig::headset(), shared_pcm::pcm_u8())
                    .map_err(|error| format!("create the HSP headset: {error:?}"))?,
            ),
            HspRole::AudioGateway => Box::new(
                DefaultHspAudioGateway::new(
                    HspConfig::audio_gateway(channel(SERVER_CHANNEL)),
                    shared_pcm::pcm_u8(),
                )
                .map_err(|error| format!("create the HSP Audio Gateway: {error:?}"))?,
            ),
        };

        let mut session = LiveAudioSession::spawn(
            peer_role,
            PeerScenario::HspSession,
            AUDIO_PACKETS,
            false,
            host_config(role),
            PeerTuning::default(),
            device,
        )?;

        match role {
            HspRole::Headset => {
                let now = session.now();
                session
                    .device
                    .connect_to(now, PEER_ADDR)
                    .map_err(|error| format!("cannot start HSP discovery: {error:?}"))?;
                session
                    .link
                    .stack
                    .connect(now, PEER_ADDR)
                    .map_err(|error| format!("cannot page the peer: {error:?}"))?;
            }
            HspRole::AudioGateway => {
                let now = session.now();
                session
                    .device
                    .start_listening(now)
                    .map_err(|error| format!("cannot start HSP listening: {error:?}"))?;
            }
        }

        Ok(Self { session, role })
    }

    /// Returns the local role.
    pub const fn role(&self) -> HspRole {
        self.role
    }

    /// Returns the current profile state.
    pub fn state(&self) -> bt_classic_hsp::HspState {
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
}

impl Deref for HspHarness {
    type Target = LiveAudioSession<Box<dyn HspDevice>>;

    fn deref(&self) -> &Self::Target {
        &self.session
    }
}

impl DerefMut for HspHarness {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.session
    }
}

impl LiveAudioDevice for Box<dyn HspDevice> {
    type Event = HspEvent;

    const NAME: &'static str = "HSP";

    fn handle_record(&mut self, now: Instant, record: &CoreRecord) -> Result<(), String> {
        if let Some(input) = shared_hsp::input(record) {
            self.handle_core_event(now, &input)
                .map_err(|error| format!("the HSP profile rejected a core event: {error:?}"))?;
        }
        Ok(())
    }

    fn apply_actions(
        &mut self,
        link: &mut HciLink,
        now: Instant,
        pending_sco: &mut PendingSco,
    ) -> Result<(), String> {
        while let Some(action) = self.poll_action() {
            shared_hsp::apply_action(&mut link.stack, now, action, &mut link.pending, pending_sco)?;
        }
        Ok(())
    }

    fn handle_timeout(&mut self, now: Instant) {
        HspFacade::handle_timeout(self.as_mut(), now);
    }

    fn poll_event(&mut self) -> Option<HspEvent> {
        HspFacade::poll_event(self.as_mut())
    }

    fn error_message(event: &HspEvent) -> Option<String> {
        match event {
            HspEvent::Error(error) => Some(format!("the HSP profile reported an error: {error:?}")),
            _ => None,
        }
    }

    fn state_text(&self) -> String {
        format!("{:?}", HspFacade::state(self.as_ref()))
    }

    fn buffered_samples(&self) -> usize {
        HspFacade::buffered_samples(self.as_ref())
    }

    fn write_pcm(&mut self, samples: &[i8]) -> Result<usize, String> {
        HspFacade::write_pcm(self.as_mut(), samples)
            .map_err(|error| format!("cannot write PCM: {error:?}"))
    }

    fn read_pcm(&mut self, out: &mut [i8]) -> usize {
        HspFacade::read_pcm(self.as_mut(), out)
    }
}
fn host_config(role: HspRole) -> HostConfig {
    let (scan_enable, auto_accept_connections, server): (ScanEnable, bool, ServiceSet) = match role
    {
        HspRole::Headset => (ScanEnable::None, false, ServiceSet::empty()),
        HspRole::AudioGateway => {
            static RECORDS: [bt_classic_core::ServiceRecord; 2] =
                *bt_classic_hsp::hsp_records!(SERVER_CHANNEL);
            (
                ScanEnable::Page,
                true,
                sdp_services_from_records![RECORDS[0], RECORDS[1]],
            )
        }
    };
    HostConfig {
        // Both roles receive an SCO request: the Audio Gateway initiates it in
        // the usual HSP flow, while a Headset must accept it. The profile
        // applies its own `accept_sco` policy once the core forwards it.
        accept_incoming_sco: true,
        scan_enable,
        auto_accept_connections,
        sdp: SdpConfig {
            services: server,
            ..SdpConfig::default()
        },
        ..HostConfig::default()
    }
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
        if received < expected.saturating_sub(AUDIO_PACKET_BYTES as u32) {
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
        let received = harness.read_pcm(AUDIO_SAMPLES)?;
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
        let received = harness.read_pcm(AUDIO_SAMPLES)?;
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
