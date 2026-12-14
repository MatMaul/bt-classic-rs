//! Shared harness for the live HFP interoperability tests.
//!
//! Each test spawns a peer that acts as an HFP Audio Gateway or Hands-Free unit,
//! drives one of our [`HfpAudioGateway`] or [`HfpHandsFree`] facades over a real
//! HCI link, and exercises SDP discovery, RFCOMM service-level setup, feature
//! and indicator negotiation, call control, SCO audio setup/teardown, and
//! (against Bumble) PCM flow.
//!
//! The peer-independent bodies live here so the Bumble, BTstack, and Zephyr
//! suites all assert the same Rust-side behavior. Peer capabilities differ:
//! Bumble and BTstack can carry PCM over the virtual SCO link (BTstack needs
//! [`PeerTuning::hfp_audio`]), while Zephyr only exposes the audio link's
//! control plane in this harness.
#![allow(dead_code)]

use std::ops::{Deref, DerefMut};
use std::time::Duration as StdDuration;

use bt_classic_core::{HostConfig, ScanEnable, SdpConfig, ServiceSet, sdp_services_from_records};
use bt_classic_hfp::ServerChannel;
use bt_classic_hfp::{AudioCodec, CallState, Error as HfpError, PhoneNumber};
use bt_classic_hfp::{
    DefaultHfpAudioGateway, DefaultHfpHandsFree, HfpAudioGateway, HfpConfig, HfpEvent, HfpFacade,
    HfpHandsFree, HfpRole,
};
use bt_classic_tests::support::{
    hfp as shared_hfp, pcm as shared_pcm, pending::PendingSco, record::CoreRecord,
};
use bt_core::{BdAddr, Instant};

pub use super::audio::{
    AUDIO_BYTES, AUDIO_PACKETS, AUDIO_SAMPLES_PER_PACKET, MSBC_AUDIO_SAMPLES,
    MSBC_SAMPLES_PER_PACKET, audio_payload, audio_payload_i16,
};
use super::interop::{HciLink, PEER_ADDR, PeerOutcome, PeerRole, PeerScenario, PeerTuning};
use super::live_audio::{CONNECT_TIMEOUT, EVENT_TIMEOUT, LiveAudioDevice, LiveAudioSession};

/// The RFCOMM server channel an HFP Audio Gateway listens on.
pub const SERVER_CHANNEL: u8 = 3;

fn channel(raw: u8) -> ServerChannel {
    ServerChannel::new(raw).unwrap()
}

/// The feature masks advertised by the default narrow-band configuration.
const HF_FEATURES: u16 = 0x0077;
const AG_FEATURES: u16 = 0x01eb;
/// The same masks with wideband speech and codec negotiation enabled.
const WIDEBAND_HF_FEATURES: u16 = 0x02f7;
const WIDEBAND_AG_FEATURES: u16 = 0x0beb;
const PROFILE_VERSION: u16 = 0x0105;
/// HFP 1.6 introduced codec negotiation and wideband speech.
const WIDEBAND_PROFILE_VERSION: u16 = 0x0106;
const HF_FEATURE_CODEC_NEGOTIATION: u32 = 1 << 7;
const AG_FEATURE_CODEC_NEGOTIATION: u32 = 1 << 9;

/// What a peer can do beyond the mandatory HFP control plane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HfpCapabilities {
    /// The peer can exchange SCO payload bytes with us.
    pub audio_data: bool,
    /// The peer reports the volume commands it receives.
    pub peer_volume: bool,
}

impl HfpCapabilities {
    /// Full control plane and bidirectional PCM.
    pub const FULL: Self = Self {
        audio_data: true,
        peer_volume: true,
    };

    /// Control plane plus the audio link, without PCM telemetry.
    pub const CONTROL_ONLY: Self = Self {
        audio_data: false,
        peer_volume: true,
    };
}

/// The codec a live HFP session negotiates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HfpCodec {
    /// Narrowband CVSD, coded by the controller.
    Cvsd,
    /// Wideband mSBC. PCM is exchanged as 16-bit samples when the peer reports
    /// [`HfpCapabilities::audio_data`].
    Msbc,
}

impl HfpCodec {
    pub(crate) const fn audio_codec(self) -> AudioCodec {
        match self {
            Self::Cvsd => AudioCodec::Cvsd,
            Self::Msbc => AudioCodec::Msbc,
        }
    }

    pub(crate) const fn wideband(self) -> bool {
        matches!(self, Self::Msbc)
    }

    pub(crate) const fn result_name(self) -> &'static str {
        match self {
            Self::Cvsd => "cvsd",
            Self::Msbc => "msbc",
        }
    }
}

/// Role-specific operations exposed by both facades.
pub trait HfpDevice: HfpFacade {
    fn connect_to(&mut self, now: Instant, addr: BdAddr) -> Result<(), HfpError>;
    fn start_listening(&mut self, now: Instant) -> Result<(), HfpError>;
    fn incoming_call(&mut self, now: Instant, number: Option<PhoneNumber>) -> Result<(), HfpError>;
    fn answer(&mut self, now: Instant) -> Result<(), HfpError>;
    fn hang_up(&mut self, now: Instant) -> Result<(), HfpError>;
    fn set_speaker_gain(&mut self, now: Instant, gain: u8) -> Result<(), HfpError>;
    fn set_microphone_gain(&mut self, now: Instant, gain: u8) -> Result<(), HfpError>;
}

impl HfpDevice for DefaultHfpHandsFree<'static> {
    fn connect_to(&mut self, now: Instant, addr: BdAddr) -> Result<(), HfpError> {
        self.connect(now, addr)
    }

    fn start_listening(&mut self, _now: Instant) -> Result<(), HfpError> {
        Err(HfpError::UnexpectedState)
    }

    fn incoming_call(
        &mut self,
        _now: Instant,
        _number: Option<PhoneNumber>,
    ) -> Result<(), HfpError> {
        Err(HfpError::UnexpectedState)
    }

    fn answer(&mut self, now: Instant) -> Result<(), HfpError> {
        HfpHandsFree::answer(self, now)
    }

    fn hang_up(&mut self, now: Instant) -> Result<(), HfpError> {
        HfpHandsFree::hang_up(self, now)
    }

    fn set_speaker_gain(&mut self, now: Instant, gain: u8) -> Result<(), HfpError> {
        self.set_speaker_gain(now, gain)
    }

    fn set_microphone_gain(&mut self, now: Instant, gain: u8) -> Result<(), HfpError> {
        self.set_microphone_gain(now, gain)
    }
}

impl HfpDevice for DefaultHfpAudioGateway<'static> {
    fn connect_to(&mut self, _now: Instant, _addr: BdAddr) -> Result<(), HfpError> {
        Err(HfpError::UnexpectedState)
    }

    fn start_listening(&mut self, now: Instant) -> Result<(), HfpError> {
        self.listen(now)
    }

    fn incoming_call(&mut self, now: Instant, number: Option<PhoneNumber>) -> Result<(), HfpError> {
        HfpAudioGateway::incoming_call(self, now, number)
    }

    fn answer(&mut self, now: Instant) -> Result<(), HfpError> {
        HfpAudioGateway::answer(self, now)
    }

    fn hang_up(&mut self, now: Instant) -> Result<(), HfpError> {
        HfpAudioGateway::hang_up(self, now)
    }

    fn set_speaker_gain(&mut self, now: Instant, gain: u8) -> Result<(), HfpError> {
        self.set_speaker_gain(now, gain)
    }

    fn set_microphone_gain(&mut self, now: Instant, gain: u8) -> Result<(), HfpError> {
        self.set_microphone_gain(now, gain)
    }
}

/// A spawned HFP peer together with our facade and HCI link.
pub struct HfpHarness {
    session: LiveAudioSession<Box<dyn HfpDevice>>,
    role: HfpRole,
}

impl HfpHarness {
    /// Spawns a peer, brings up the HCI link, and starts the HFP session.
    pub fn start(role: HfpRole, codec: HfpCodec, tuning: PeerTuning) -> Result<Self, String> {
        let peer_role = match role {
            HfpRole::HandsFree => PeerRole::HfpAudioGateway,
            HfpRole::AudioGateway => PeerRole::HfpHandsFree,
        };
        let wideband = codec.wideband();
        let device: Box<dyn HfpDevice> = match role {
            HfpRole::HandsFree => Box::new(
                DefaultHfpHandsFree::new(
                    HfpConfig::hands_free().with_wideband(wideband),
                    shared_pcm::pcm_i16(),
                )
                .map_err(|error| format!("create the HFP Hands-Free unit: {error:?}"))?,
            ),
            HfpRole::AudioGateway => Box::new(
                DefaultHfpAudioGateway::new(
                    HfpConfig::audio_gateway(channel(SERVER_CHANNEL)).with_wideband(wideband),
                    shared_pcm::pcm_i16(),
                )
                .map_err(|error| format!("create the HFP Audio Gateway: {error:?}"))?,
            ),
        };

        let mut session = LiveAudioSession::spawn(
            peer_role,
            PeerScenario::HfpSession,
            AUDIO_PACKETS,
            wideband,
            host_config(role, wideband),
            tuning,
            device,
        )?;

        match role {
            HfpRole::HandsFree => {
                let now = session.now();
                session
                    .device
                    .connect_to(now, PEER_ADDR)
                    .map_err(|error| format!("cannot start HFP discovery: {error:?}"))?;
                session
                    .link
                    .stack
                    .connect(now, PEER_ADDR)
                    .map_err(|error| format!("cannot page the peer: {error:?}"))?;
            }
            HfpRole::AudioGateway => {
                let now = session.now();
                session
                    .device
                    .start_listening(now)
                    .map_err(|error| format!("cannot start HFP listening: {error:?}"))?;
            }
        }

        Ok(Self { session, role })
    }

    /// Returns the local role.
    pub const fn role(&self) -> HfpRole {
        self.role
    }

    /// Returns the current profile state.
    pub fn state(&self) -> bt_classic_hfp::HfpState {
        self.device.state()
    }

    /// Waits for the RFCOMM service-level connection.
    pub fn wait_for_slc(&mut self) -> Result<(), String> {
        self.wait_for_event(CONNECT_TIMEOUT, |event| {
            matches!(event, HfpEvent::ServiceLevelConnection { .. })
        })?;
        if !self.device.is_connected() {
            return Err("the profile did not report a connected session".into());
        }
        if self.device.peer_features() == 0 {
            return Err("the peer did not report its HFP features".into());
        }
        Ok(())
    }
}

impl Deref for HfpHarness {
    type Target = LiveAudioSession<Box<dyn HfpDevice>>;

    fn deref(&self) -> &Self::Target {
        &self.session
    }
}

impl DerefMut for HfpHarness {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.session
    }
}

impl LiveAudioDevice for Box<dyn HfpDevice> {
    type Event = HfpEvent;

    const NAME: &'static str = "HFP";

    fn handle_record(&mut self, now: Instant, record: &CoreRecord) -> Result<(), String> {
        if let Some(input) = shared_hfp::input(record) {
            self.handle_core_event(now, &input)
                .map_err(|error| format!("the HFP profile rejected a core event: {error:?}"))?;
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
            shared_hfp::apply_action(&mut link.stack, now, action, &mut link.pending, pending_sco)?;
        }
        Ok(())
    }

    fn handle_timeout(&mut self, now: Instant) {
        HfpFacade::handle_timeout(self.as_mut(), now);
    }

    fn poll_event(&mut self) -> Option<HfpEvent> {
        HfpFacade::poll_event(self.as_mut())
    }

    fn error_message(event: &HfpEvent) -> Option<String> {
        match event {
            HfpEvent::Error(error) => Some(format!("the HFP profile reported an error: {error:?}")),
            _ => None,
        }
    }

    fn state_text(&self) -> String {
        format!("{:?}", HfpFacade::state(self.as_ref()))
    }

    fn buffered_samples(&self) -> usize {
        HfpFacade::buffered_samples(self.as_ref())
    }

    fn write_pcm(&mut self, samples: &[i8]) -> Result<usize, String> {
        HfpFacade::write_pcm(self.as_mut(), samples)
            .map_err(|error| format!("cannot write PCM: {error:?}"))
    }

    fn read_pcm(&mut self, out: &mut [i8]) -> usize {
        HfpFacade::read_pcm(self.as_mut(), out)
    }

    fn write_pcm_i16(&mut self, samples: &[i16]) -> Result<usize, String> {
        HfpFacade::write_pcm_i16(self.as_mut(), samples)
            .map_err(|error| format!("cannot write 16-bit PCM: {error:?}"))
    }

    fn read_pcm_i16(&mut self, out: &mut [i16]) -> usize {
        HfpFacade::read_pcm_i16(self.as_mut(), out)
    }
}

fn host_config(role: HfpRole, wideband: bool) -> HostConfig {
    let (scan_enable, auto_accept_connections, server): (ScanEnable, bool, ServiceSet) = match role
    {
        // The Hands-Free unit advertises its own record so a peer Audio
        // Gateway that queries it (Zephyr, for example) sees the profile
        // version and supported features.
        HfpRole::HandsFree => (
            ScanEnable::None,
            false,
            if wideband {
                static RECORD: [bt_classic_core::ServiceRecord; 1] =
                    [bt_classic_hfp::hfp_hands_free_record!(
                        SERVER_CHANNEL,
                        WIDEBAND_HF_FEATURES,
                        WIDEBAND_PROFILE_VERSION
                    )];
                sdp_services_from_records![RECORD[0]]
            } else {
                static RECORD: [bt_classic_core::ServiceRecord; 1] =
                    [bt_classic_hfp::hfp_hands_free_record!(
                        SERVER_CHANNEL,
                        HF_FEATURES,
                        PROFILE_VERSION
                    )];
                sdp_services_from_records![RECORD[0]]
            },
        ),
        HfpRole::AudioGateway => (
            ScanEnable::Page,
            true,
            if wideband {
                static RECORD: [bt_classic_core::ServiceRecord; 1] =
                    [bt_classic_hfp::hfp_audio_gateway_record!(
                        SERVER_CHANNEL,
                        WIDEBAND_AG_FEATURES,
                        WIDEBAND_PROFILE_VERSION
                    )];
                sdp_services_from_records![RECORD[0]]
            } else {
                static RECORD: [bt_classic_core::ServiceRecord; 1] =
                    [bt_classic_hfp::hfp_audio_gateway_record!(
                        SERVER_CHANNEL,
                        AG_FEATURES,
                        PROFILE_VERSION
                    )];
                sdp_services_from_records![RECORD[0]]
            },
        ),
    };
    HostConfig {
        // Both roles receive an SCO request: the Audio Gateway initiates it in
        // the usual HFP flow, while a Hands-Free unit must accept it. The
        // profile applies its own `accept_sco` policy once the core forwards
        // it.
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

fn assert_peer(
    outcome: &PeerOutcome,
    capabilities: HfpCapabilities,
    codec: HfpCodec,
) -> Result<(), String> {
    outcome.require_success()?;

    for (field, description) in [
        ("hfp_slc", "the service-level connection"),
        ("hfp_ring", "RING"),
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
            "the peer did not observe a volume change; error: {:?}; result: {:?}; \
             peer log:\n{}",
            outcome.text("error"),
            outcome.fields,
            outcome.log_tail
        ));
    }
    if !outcome.bool("hfp_valid")? {
        return Err(format!(
            "the peer rejected the session: {:?}",
            outcome.text("error")
        ));
    }
    if let Some(reported) = outcome.text("hfp_codec") {
        if reported != codec.result_name() {
            return Err(format!(
                "the peer negotiated {reported}, expected {}",
                codec.result_name()
            ));
        }
    } else if codec != HfpCodec::Cvsd {
        return Err("the peer did not report the negotiated codec".into());
    }
    if capabilities.audio_data {
        match codec {
            HfpCodec::Cvsd => {
                let expected = AUDIO_BYTES as u32;
                let received = outcome.u32("hfp_audio_rx")?;
                if received < expected.saturating_sub(AUDIO_SAMPLES_PER_PACKET as u32) {
                    return Err(format!(
                        "the peer received {received} of {expected} PCM bytes"
                    ));
                }
                let sent = outcome.u32("hfp_audio_tx")?;
                if sent != expected {
                    return Err(format!("the peer sent {sent} of {expected} PCM bytes"));
                }
                if !outcome.bool("hfp_audio_valid")? {
                    return Err("the peer rejected the PCM sequence".into());
                }
            }
            HfpCodec::Msbc => {
                let expected = MSBC_AUDIO_SAMPLES as u32;
                let received = outcome.u32("hfp_audio_rx")?;
                if received < expected.saturating_sub(MSBC_SAMPLES_PER_PACKET as u32) {
                    return Err(format!(
                        "the peer decoded {received} of {expected} mSBC PCM samples"
                    ));
                }
                let sent = outcome.u32("hfp_audio_tx")?;
                if sent != expected {
                    return Err(format!(
                        "the peer encoded {sent} of {expected} mSBC PCM samples"
                    ));
                }
                if !outcome.bool("hfp_audio_valid")? {
                    return Err("the peer rejected the mSBC stream".into());
                }
            }
        }
    }
    Ok(())
}

/// Asserts the HFP half of a combined A2DP/HFP peer result.
pub fn assert_hfp_outcome(
    outcome: &PeerOutcome,
    codec: HfpCodec,
    capabilities: HfpCapabilities,
) -> Result<(), String> {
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

/// Runs our Hands-Free unit against a peer Audio Gateway with CVSD.
pub fn hands_free_connects_to_a_peer_audio_gateway(
    capabilities: HfpCapabilities,
) -> Result<(), String> {
    hands_free_connects_to_a_peer_audio_gateway_with_tuning(capabilities, PeerTuning::default())
}

/// Runs our Hands-Free unit against a peer Audio Gateway with CVSD and explicit
/// peer tuning (for example [`PeerTuning::hfp_audio`]).
pub fn hands_free_connects_to_a_peer_audio_gateway_with_tuning(
    capabilities: HfpCapabilities,
    tuning: PeerTuning,
) -> Result<(), String> {
    run_hands_free(capabilities, HfpCodec::Cvsd, tuning)
}

/// Runs our Hands-Free unit against a peer Audio Gateway that offers mSBC.
pub fn hands_free_negotiates_msbc_with_a_peer_audio_gateway(
    capabilities: HfpCapabilities,
) -> Result<(), String> {
    hands_free_negotiates_msbc_with_a_peer_audio_gateway_with_tuning(
        capabilities,
        PeerTuning::default(),
    )
}

/// Runs our Hands-Free unit against a peer Audio Gateway that offers mSBC, with
/// explicit peer tuning.
pub fn hands_free_negotiates_msbc_with_a_peer_audio_gateway_with_tuning(
    capabilities: HfpCapabilities,
    tuning: PeerTuning,
) -> Result<(), String> {
    run_hands_free(capabilities, HfpCodec::Msbc, tuning)
}

fn exchange_pcm(
    harness: &mut HfpHarness,
    capabilities: HfpCapabilities,
    codec: HfpCodec,
) -> Result<(), String> {
    if !capabilities.audio_data {
        return Ok(());
    }
    match codec {
        HfpCodec::Cvsd => {
            let payload = audio_payload();
            harness.write_pcm(&payload)?;
            harness.wait_for_tx_drained()?;
            let received = harness.read_pcm(AUDIO_BYTES)?;
            if received != payload {
                return Err("the peer PCM sequence did not match".into());
            }
        }
        HfpCodec::Msbc => {
            let payload = audio_payload_i16();
            harness.write_pcm_i16(&payload)?;
            harness.wait_for_tx_drained()?;
            let received = harness.read_pcm_i16(MSBC_AUDIO_SAMPLES)?;
            if received.len() != MSBC_AUDIO_SAMPLES {
                return Err(format!(
                    "the peer mSBC stream produced {} of {} samples",
                    received.len(),
                    MSBC_AUDIO_SAMPLES
                ));
            }
            if received.iter().all(|&sample| sample == 0) {
                return Err("the peer mSBC stream decoded to silence".into());
            }
        }
    }
    Ok(())
}

fn run_hands_free(
    capabilities: HfpCapabilities,
    codec: HfpCodec,
    tuning: PeerTuning,
) -> Result<(), String> {
    let expected = codec.audio_codec();
    let mut harness = HfpHarness::start(HfpRole::HandsFree, codec, tuning)?;
    harness.wait_for_slc()?;
    if codec == HfpCodec::Msbc && harness.device.peer_features() & AG_FEATURE_CODEC_NEGOTIATION == 0
    {
        return Err(format!(
            "the peer Audio Gateway does not advertise codec negotiation: {:#x}",
            harness.device.peer_features()
        ));
    }

    harness.wait_for_event(EVENT_TIMEOUT, |event| {
        matches!(event, HfpEvent::Ring { .. })
    })?;
    harness.wait_for_event(EVENT_TIMEOUT, |event| {
        matches!(
            event,
            HfpEvent::CallState {
                state: CallState::Incoming,
                ..
            }
        )
    })?;

    let now = harness.now();
    harness
        .device
        .set_speaker_gain(now, 5)
        .map_err(|error| format!("cannot set the speaker gain: {error:?}"))?;
    harness.pump()?;
    let now = harness.now();
    harness
        .device
        .set_microphone_gain(now, 12)
        .map_err(|error| format!("cannot set the microphone gain: {error:?}"))?;
    harness.pump()?;
    // Let the peer receive and decode both gain commands before the call moves
    // on; some peers report volume asynchronously.
    harness.settle(StdDuration::from_millis(300))?;

    let now = harness.now();
    harness
        .device
        .answer(now)
        .map_err(|error| format!("cannot answer the call: {error:?}"))?;

    harness.wait_for_event(EVENT_TIMEOUT, |event| {
        matches!(
            event,
            HfpEvent::AudioConnected { codec: seen, .. } if *seen == expected
        )
    })?;
    if harness.device.codec() != expected {
        return Err(format!(
            "the negotiated codec was {:?}, expected {:?}",
            harness.device.codec(),
            expected
        ));
    }
    harness.wait_for_event(EVENT_TIMEOUT, |event| {
        matches!(
            event,
            HfpEvent::CallState {
                state: CallState::Active,
                ..
            }
        )
    })?;

    exchange_pcm(&mut harness, capabilities, codec)?;

    let now = harness.now();
    harness
        .device
        .hang_up(now)
        .map_err(|error| format!("cannot hang up: {error:?}"))?;
    harness.wait_for_event(EVENT_TIMEOUT, |event| {
        matches!(event, HfpEvent::AudioDisconnected { .. })
    })?;

    let now = harness.now();
    harness
        .device
        .disconnect(now)
        .map_err(|error| format!("cannot disconnect the HFP session: {error:?}"))?;
    harness.wait_for_event(EVENT_TIMEOUT, |event| {
        matches!(event, HfpEvent::Disconnected { .. })
    })?;

    if harness.device.protocol_errors() != 0 {
        return Err(format!(
            "the profile rejected {} AT lines",
            harness.device.protocol_errors()
        ));
    }

    let outcome = harness.finish()?;
    assert_peer(&outcome, capabilities, codec)
}

/// Runs our Audio Gateway against a peer Hands-Free unit with CVSD.
pub fn audio_gateway_accepts_a_peer_hands_free(
    capabilities: HfpCapabilities,
) -> Result<(), String> {
    audio_gateway_accepts_a_peer_hands_free_with_tuning(capabilities, PeerTuning::default())
}

/// Runs our Audio Gateway against a peer Hands-Free unit with CVSD and explicit
/// peer tuning (for example [`PeerTuning::hfp_audio`]).
pub fn audio_gateway_accepts_a_peer_hands_free_with_tuning(
    capabilities: HfpCapabilities,
    tuning: PeerTuning,
) -> Result<(), String> {
    run_audio_gateway(capabilities, HfpCodec::Cvsd, tuning)
}

/// Runs our Audio Gateway against a peer Hands-Free unit that offers mSBC.
pub fn audio_gateway_negotiates_msbc_with_a_peer_hands_free(
    capabilities: HfpCapabilities,
) -> Result<(), String> {
    audio_gateway_negotiates_msbc_with_a_peer_hands_free_with_tuning(
        capabilities,
        PeerTuning::default(),
    )
}

/// Runs our Audio Gateway against a peer Hands-Free unit that offers mSBC, with
/// explicit peer tuning.
pub fn audio_gateway_negotiates_msbc_with_a_peer_hands_free_with_tuning(
    capabilities: HfpCapabilities,
    tuning: PeerTuning,
) -> Result<(), String> {
    run_audio_gateway(capabilities, HfpCodec::Msbc, tuning)
}

fn run_audio_gateway(
    capabilities: HfpCapabilities,
    codec: HfpCodec,
    tuning: PeerTuning,
) -> Result<(), String> {
    let expected = codec.audio_codec();
    let mut harness = HfpHarness::start(HfpRole::AudioGateway, codec, tuning)?;
    harness.wait_for_slc()?;
    if codec == HfpCodec::Msbc && harness.device.peer_features() & HF_FEATURE_CODEC_NEGOTIATION == 0
    {
        return Err(format!(
            "the peer Hands-Free unit does not advertise codec negotiation: {:#x}",
            harness.device.peer_features()
        ));
    }

    // Our Audio Gateway marks the SLC established when it receives `AT+CMER`.
    // A peer Hands-Free unit may still be running its optional `AT+CLIP`,
    // `AT+CCWA`, `AT+NREC`, and `AT+CMEE` steps, so let it settle before the
    // first unsolicited call notification.
    harness.settle(StdDuration::from_millis(500))?;

    let now = harness.now();
    harness
        .device
        .incoming_call(now, None)
        .map_err(|error| format!("cannot announce an incoming call: {error:?}"))?;

    harness.wait_for_event(EVENT_TIMEOUT, |event| {
        matches!(
            event,
            HfpEvent::CallState {
                state: CallState::Active,
                ..
            }
        )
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
    // Let the peer receive and decode both gain commands before the call moves
    // on; some peers report volume asynchronously.
    harness.settle(StdDuration::from_millis(300))?;

    harness.wait_for_event(EVENT_TIMEOUT, |event| {
        matches!(
            event,
            HfpEvent::AudioConnected { codec: seen, .. } if *seen == expected
        )
    })?;
    if harness.device.codec() != expected {
        return Err(format!(
            "the negotiated codec was {:?}, expected {:?}",
            harness.device.codec(),
            expected
        ));
    }

    exchange_pcm(&mut harness, capabilities, codec)?;

    let now = harness.now();
    harness
        .device
        .hang_up(now)
        .map_err(|error| format!("cannot hang up: {error:?}"))?;
    harness.wait_for_event(EVENT_TIMEOUT, |event| {
        matches!(event, HfpEvent::AudioDisconnected { .. })
    })?;

    let now = harness.now();
    harness
        .device
        .disconnect(now)
        .map_err(|error| format!("cannot disconnect the HFP session: {error:?}"))?;
    harness.wait_for_event(EVENT_TIMEOUT, |event| {
        matches!(event, HfpEvent::Disconnected { .. })
    })?;

    if harness.device.protocol_errors() != 0 {
        return Err(format!(
            "the profile rejected {} AT lines",
            harness.device.protocol_errors()
        ));
    }

    let outcome = harness.finish()?;
    assert_peer(&outcome, capabilities, codec)
}
