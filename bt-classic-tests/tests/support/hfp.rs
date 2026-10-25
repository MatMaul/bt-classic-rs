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
//! Bumble can carry PCM over the virtual SCO link, while BTstack and Zephyr only
//! expose the audio link's control plane in this harness.
#![allow(dead_code)]

use std::collections::VecDeque;
use std::os::unix::net::UnixStream;
use std::thread;
use std::time::{Duration as StdDuration, Instant as StdInstant};

use bt_classic_core::{
    BdAddr, ChannelId, ConnHandle, DefaultStack, Event as CoreEvent, Instant, PsmPolicy,
    ScanEnable, SdpConfig, StackConfig,
};
use bt_classic_hfp::hfp::{
    DefaultHfpAudioGateway, DefaultHfpHandsFree, HfpAction, HfpAudioGateway, HfpConfig, HfpEvent,
    HfpFacade, HfpHandsFree, HfpInput, HfpRole,
};
use bt_classic_hfp::{AudioCodec, CallState, Error as HfpError, PhoneNumber};
use bt_classic_rfcomm::{PSM, RfcommAction};

use super::interop::{
    Clock, HciLink, PEER_ADDR, Peer, PeerOptions, PeerOutcome, PeerRole, PeerScenario,
};

/// The RFCOMM server channel an HFP Audio Gateway listens on.
pub const SERVER_CHANNEL: u8 = 3;

/// The number of SCO packets each side sends in a session.
pub const AUDIO_PACKETS: u32 = 8;

/// Samples carried by one narrow-band SCO packet.
pub const AUDIO_SAMPLES_PER_PACKET: usize = 60;

/// Total PCM bytes exchanged in each direction.
pub const AUDIO_BYTES: usize = AUDIO_PACKETS as usize * AUDIO_SAMPLES_PER_PACKET;

const CONNECT_TIMEOUT: StdDuration = StdDuration::from_secs(25);
const EVENT_TIMEOUT: StdDuration = StdDuration::from_secs(25);
const FINISH_TIMEOUT: StdDuration = StdDuration::from_secs(40);
const PEER_DURATION: StdDuration = StdDuration::from_secs(60);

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
    /// Wideband mSBC. The live tests assert the negotiation and audio link but
    /// deliberately skip PCM exchange.
    Msbc,
}

impl HfpCodec {
    const fn audio_codec(self) -> AudioCodec {
        match self {
            Self::Cvsd => AudioCodec::Cvsd,
            Self::Msbc => AudioCodec::Msbc,
        }
    }

    const fn wideband(self) -> bool {
        matches!(self, Self::Msbc)
    }

    const fn result_name(self) -> &'static str {
        match self {
            Self::Cvsd => "cvsd",
            Self::Msbc => "msbc",
        }
    }
}

/// The deterministic PCM sequence both sides exchange.
pub fn audio_payload() -> Vec<i8> {
    (0..AUDIO_BYTES)
        .map(|index| ((index * 3) & 0xff) as i8)
        .collect()
}

/// Role-specific operations exposed by both facades.
trait HfpDevice: HfpFacade {
    fn connect_to(&mut self, now: Instant, addr: BdAddr) -> Result<(), HfpError>;
    fn start_listening(&mut self, now: Instant) -> Result<(), HfpError>;
    fn incoming_call(&mut self, now: Instant, number: Option<PhoneNumber>) -> Result<(), HfpError>;
    fn answer(&mut self, now: Instant) -> Result<(), HfpError>;
    fn hang_up(&mut self, now: Instant) -> Result<(), HfpError>;
    fn set_speaker_gain(&mut self, now: Instant, gain: u8) -> Result<(), HfpError>;
    fn set_microphone_gain(&mut self, now: Instant, gain: u8) -> Result<(), HfpError>;
}

impl HfpDevice for DefaultHfpHandsFree {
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

impl HfpDevice for DefaultHfpAudioGateway {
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
    peer: Peer,
    link: HciLink,
    clock: Clock,
    device: Box<dyn HfpDevice>,
    role: HfpRole,
    events: Vec<HfpEvent>,
    pending_sco: VecDeque<(ConnHandle, Vec<u8>)>,
    pending_l2cap: VecDeque<(ChannelId, Vec<u8>)>,
    handle: Option<ConnHandle>,
}

impl HfpHarness {
    /// Spawns a peer, brings up the HCI link, and starts the HFP session.
    pub fn start(role: HfpRole, codec: HfpCodec) -> Result<Self, String> {
        let peer_role = match role {
            HfpRole::HandsFree => PeerRole::HfpAudioGateway,
            HfpRole::AudioGateway => PeerRole::HfpHandsFree,
        };

        let wideband = codec.wideband();
        let clock = Clock::new();
        let mut peer = Peer::spawn(PeerOptions {
            role: peer_role,
            scenario: PeerScenario::HfpSession,
            packets: AUDIO_PACKETS,
            duration: PEER_DURATION,
            wideband,
        })
        .map_err(|error| format!("spawn peer: {error}"))?;
        peer.wait_ready(StdDuration::from_secs(20))?;

        let stream = UnixStream::connect(peer.socket_path())
            .map_err(|error| format!("connect to peer HCI socket: {error}"))?;
        let mut link = HciLink::new(stream, DefaultStack::new(stack_config(role, wideband)))
            .map_err(|error| format!("wrap HCI socket: {error}"))?;
        link.stack.init(clock.now());
        wait_initialized(&mut link, &clock)?;
        link.stack
            .register_psm(PSM, PsmPolicy::manual(672))
            .map_err(|error| format!("register the RFCOMM PSM: {error:?}"))?;

        let device: Box<dyn HfpDevice> = match role {
            HfpRole::HandsFree => Box::new(
                DefaultHfpHandsFree::new(HfpConfig::hands_free().with_wideband(wideband))
                    .map_err(|error| format!("create the HFP Hands-Free unit: {error:?}"))?,
            ),
            HfpRole::AudioGateway => Box::new(
                DefaultHfpAudioGateway::new(
                    HfpConfig::audio_gateway(SERVER_CHANNEL).with_wideband(wideband),
                )
                .map_err(|error| format!("create the HFP Audio Gateway: {error:?}"))?,
            ),
        };

        let mut harness = Self {
            peer,
            link,
            clock,
            device,
            role,
            events: Vec::new(),
            pending_sco: VecDeque::new(),
            pending_l2cap: VecDeque::new(),
            handle: None,
        };

        harness
            .peer
            .signal_rust_ready()
            .map_err(|error| format!("signal rust ready: {error}"))?;

        match role {
            HfpRole::HandsFree => {
                let now = harness.clock.now();
                harness
                    .device
                    .connect_to(now, PEER_ADDR)
                    .map_err(|error| format!("cannot start HFP discovery: {error:?}"))?;
                harness
                    .link
                    .stack
                    .connect(now, PEER_ADDR)
                    .map_err(|error| format!("cannot page the peer: {error:?}"))?;
            }
            HfpRole::AudioGateway => {
                let now = harness.clock.now();
                harness
                    .device
                    .start_listening(now)
                    .map_err(|error| format!("cannot start HFP listening: {error:?}"))?;
            }
        }

        Ok(harness)
    }

    /// The current time used by the profile.
    pub fn now(&self) -> Instant {
        self.clock.now()
    }

    /// Returns every application event observed so far.
    pub fn events(&self) -> &[HfpEvent] {
        &self.events
    }

    /// Returns the ACL connection handle, once known.
    pub const fn handle(&self) -> Option<ConnHandle> {
        self.handle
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

    /// Waits for an application event matching `predicate`.
    pub fn wait_for_event<F>(
        &mut self,
        timeout: StdDuration,
        mut predicate: F,
    ) -> Result<(), String>
    where
        F: FnMut(&HfpEvent) -> bool,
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
                    "timed out waiting for an HFP event after {timeout:?}; \
                     state {state:?}, events {events:?}; {details}; peer log:\n{log}"
                ));
            }
            thread::sleep(StdDuration::from_millis(1));
        }
    }

    /// Services the link for `duration` while the peer finishes its own setup.
    pub fn settle(&mut self, duration: StdDuration) -> Result<(), String> {
        let deadline = StdInstant::now() + duration;
        while StdInstant::now() < deadline {
            self.pump()?;
            thread::sleep(StdDuration::from_millis(2));
        }
        Ok(())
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
            pending_l2cap,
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
            if let Some(input) = hfp_input(event) {
                device
                    .handle_core_event(now, input)
                    .map_err(|error| format!("the HFP profile rejected a core event: {error:?}"))?;
            }
            Ok(())
        })?;
        if let Some(error) = failure {
            return Err(error);
        }

        flush_l2cap(link, pending_l2cap)?;
        flush_sco(link, pending_sco)?;
        apply_actions(link, device, now, pending_sco, pending_l2cap)?;
        device.handle_timeout(now);
        apply_actions(link, device, now, pending_sco, pending_l2cap)?;

        while let Some(event) = device.poll_event() {
            if let HfpEvent::Error(error) = event {
                events.push(event);
                return Err(format!("the HFP profile reported an error: {error:?}"));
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

fn stack_config(role: HfpRole, wideband: bool) -> StackConfig {
    let (scan_enable, auto_accept_connections, server): (
        ScanEnable,
        bool,
        Option<&'static [bt_classic_core::ServiceRecord]>,
    ) = match role {
        // The Hands-Free unit advertises its own record so a peer Audio
        // Gateway that queries it (Zephyr, for example) sees the profile
        // version and supported features.
        HfpRole::HandsFree => (
            ScanEnable::None,
            false,
            Some(if wideband {
                &*bt_classic_hfp::hfp_hands_free_record!(
                    SERVER_CHANNEL,
                    WIDEBAND_HF_FEATURES,
                    WIDEBAND_PROFILE_VERSION
                )
            } else {
                &*bt_classic_hfp::hfp_hands_free_record!(
                    SERVER_CHANNEL,
                    HF_FEATURES,
                    PROFILE_VERSION
                )
            }),
        ),
        HfpRole::AudioGateway => (
            ScanEnable::Page,
            true,
            Some(if wideband {
                &*bt_classic_hfp::hfp_audio_gateway_record!(
                    SERVER_CHANNEL,
                    WIDEBAND_AG_FEATURES,
                    WIDEBAND_PROFILE_VERSION
                )
            } else {
                &*bt_classic_hfp::hfp_audio_gateway_record!(
                    SERVER_CHANNEL,
                    AG_FEATURES,
                    PROFILE_VERSION
                )
            }),
        ),
    };
    StackConfig {
        // Both roles receive an SCO request: the Audio Gateway initiates it in
        // the usual HFP flow, while a Hands-Free unit must accept it. The
        // profile applies its own `accept_sco` policy once the core forwards
        // it.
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

fn hfp_input<'a>(event: CoreEvent<'a>) -> Option<HfpInput<'a>> {
    Some(match event {
        CoreEvent::Connected { handle, addr, .. } => HfpInput::Connected { handle, addr },
        CoreEvent::Disconnected { handle, reason, .. } => HfpInput::Disconnected { handle, reason },
        CoreEvent::L2capChannelRequest { handle, cid, psm } => {
            HfpInput::L2capChannelRequest { handle, cid, psm }
        }
        CoreEvent::L2capChannelOpened {
            handle,
            cid,
            psm,
            mtu,
            direction,
        } => HfpInput::L2capChannelOpened {
            handle,
            cid,
            psm,
            mtu,
            direction,
        },
        CoreEvent::L2capData { handle, cid, data } => HfpInput::L2capData { handle, cid, data },
        CoreEvent::L2capChannelClosed {
            handle,
            cid,
            reason,
        } => HfpInput::L2capChannelClosed {
            handle,
            cid,
            reason,
        },
        CoreEvent::L2capTxReady { cid } => HfpInput::L2capTxReady { cid },
        CoreEvent::SecurityRequired {
            handle,
            requirements,
            ..
        } => HfpInput::SecurityRequired {
            handle,
            requirements,
        },
        CoreEvent::SdpServiceRecord {
            handle,
            record_handle,
            attributes,
        } => HfpInput::SdpServiceRecord {
            handle,
            record_handle,
            attributes,
        },
        CoreEvent::SdpComplete {
            handle,
            total_records,
        } => HfpInput::SdpComplete {
            handle,
            total_records,
        },
        CoreEvent::SdpMore { handle } => HfpInput::SdpMore { handle },
        CoreEvent::SdpError { handle, error } => HfpInput::SdpError { handle, error },
        CoreEvent::ScoConnectionRequest { addr, link_type } => {
            HfpInput::ScoConnectionRequest { addr, link_type }
        }
        CoreEvent::ScoConnected {
            handle,
            acl_handle,
            addr,
            link_type,
        } => HfpInput::ScoConnected {
            handle,
            acl_handle,
            addr,
            link_type,
        },
        CoreEvent::ScoConnectionFailed { addr, status } => {
            HfpInput::ScoConnectionFailed { addr, status }
        }
        CoreEvent::ScoDisconnected { handle, reason } => {
            HfpInput::ScoDisconnected { handle, reason }
        }
        CoreEvent::ScoData {
            handle,
            packet_status,
            data,
        } => HfpInput::ScoData {
            handle,
            packet_status,
            data,
        },
        CoreEvent::ScoTxReady { handle } => HfpInput::ScoTxReady { handle },
        _ => return None,
    })
}

fn flush_l2cap(
    link: &mut HciLink,
    pending: &mut VecDeque<(ChannelId, Vec<u8>)>,
) -> Result<(), String> {
    let mut remaining = VecDeque::with_capacity(pending.len());
    while let Some((cid, data)) = pending.pop_front() {
        match link.stack.l2cap_send(cid, &data) {
            Ok(()) | Err(bt_classic_core::Error::NotFound) => {}
            Err(bt_classic_core::Error::WouldBlock) => {
                remaining.push_back((cid, data));
                remaining.extend(pending.drain(..));
                break;
            }
            Err(bt_classic_core::Error::UnexpectedEvent) => {
                // The channel closed while the frame was queued.
            }
            Err(error) => return Err(format!("L2CAP send failed: {error:?}")),
        }
    }
    *pending = remaining;
    Ok(())
}

fn flush_sco(
    link: &mut HciLink,
    pending: &mut VecDeque<(ConnHandle, Vec<u8>)>,
) -> Result<(), String> {
    let mut remaining = VecDeque::with_capacity(pending.len());
    while let Some((handle, data)) = pending.pop_front() {
        match link.stack.sco_send(handle, &data) {
            Ok(()) | Err(bt_classic_core::Error::NotFound) => {}
            Err(bt_classic_core::Error::WouldBlock) => remaining.push_back((handle, data)),
            Err(error) => return Err(format!("cannot send SCO data: {error:?}")),
        }
    }
    *pending = remaining;
    Ok(())
}

fn apply_actions(
    link: &mut HciLink,
    device: &mut Box<dyn HfpDevice>,
    now: Instant,
    pending_sco: &mut VecDeque<(ConnHandle, Vec<u8>)>,
    pending_l2cap: &mut VecDeque<(ChannelId, Vec<u8>)>,
) -> Result<(), String> {
    while let Some(action) = device.poll_action() {
        match action {
            HfpAction::SdpConnect { handle } => {
                let _ = link.stack.sdp_connect(now, handle);
            }
            HfpAction::SdpSearch {
                handle,
                pattern,
                attributes,
                max_bytes,
            } => {
                let _ = link
                    .stack
                    .sdp_search_attributes(handle, pattern, attributes, max_bytes);
            }
            HfpAction::SdpContinue { handle } => {
                let _ = link.stack.sdp_continue(handle);
            }
            HfpAction::SdpDisconnect { handle } => {
                let _ = link.stack.sdp_disconnect(handle);
            }
            HfpAction::Rfcomm(action) => apply_rfcomm(link, action, now, pending_l2cap)?,
            HfpAction::SetupSco { handle, params } => {
                link.stack
                    .setup_sco(now, handle, params)
                    .map_err(|error| format!("cannot set up SCO audio: {error:?}"))?;
            }
            HfpAction::AcceptSco { handle, params } => {
                link.stack
                    .accept_sco(now, handle, params)
                    .map_err(|error| format!("cannot accept SCO audio: {error:?}"))?;
            }
            HfpAction::RejectSco { handle, reason } => {
                let _ = link.stack.reject_sco(handle, reason);
            }
            HfpAction::SendSco { handle, data } => match link.stack.sco_send(handle, data) {
                Ok(()) | Err(bt_classic_core::Error::NotFound) => {}
                Err(bt_classic_core::Error::WouldBlock) => {
                    pending_sco.push_back((handle, data.to_vec()));
                }
                Err(error) => return Err(format!("cannot send SCO data: {error:?}")),
            },
            HfpAction::DisconnectSco { handle } => {
                let _ = link.stack.disconnect_sco(handle);
            }
        }
    }
    Ok(())
}

fn apply_rfcomm(
    link: &mut HciLink,
    action: RfcommAction<'_>,
    now: Instant,
    pending_l2cap: &mut VecDeque<(ChannelId, Vec<u8>)>,
) -> Result<(), String> {
    match action {
        RfcommAction::L2capConnect {
            handle,
            psm,
            params,
        } => match link
            .stack
            .l2cap_connect_with_params(now, handle, psm, params)
        {
            Ok(_) | Err(bt_classic_core::Error::NotFound) => {}
            Err(bt_classic_core::Error::WouldBlock) => {
                link.pending_connects.push((handle, psm, params));
            }
            Err(error) => return Err(format!("outbound L2CAP connect failed: {error:?}")),
        },
        RfcommAction::L2capAccept { cid, params } => {
            link.stack
                .l2cap_accept_with_params(cid, params)
                .map_err(|error| format!("inbound L2CAP accept failed: {error:?}"))?;
        }
        RfcommAction::L2capReject { cid, result } => {
            let _ = link.stack.l2cap_reject(cid, result);
        }
        RfcommAction::L2capSend { cid, data } => {
            match link.stack.l2cap_send(cid, data) {
                Ok(()) | Err(bt_classic_core::Error::NotFound) => {}
                Err(bt_classic_core::Error::WouldBlock) => {
                    pending_l2cap.push_back((cid, data.to_vec()));
                }
                Err(bt_classic_core::Error::UnexpectedEvent) => {
                    // The peer can close the RFCOMM L2CAP channel while the
                    // session still has a queued frame. That is teardown, not
                    // a protocol failure.
                }
                Err(error) => return Err(format!("L2CAP send failed: {error:?}")),
            }
        }
        RfcommAction::L2capDisconnect { cid } => match link.stack.l2cap_disconnect(cid) {
            Ok(()) | Err(bt_classic_core::Error::NotFound) => {}
            Err(bt_classic_core::Error::WouldBlock) => {
                link.pending_disconnects.push(cid);
            }
            Err(error) => return Err(format!("L2CAP disconnect failed: {error:?}")),
        },
    }
    Ok(())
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
    if capabilities.audio_data && codec == HfpCodec::Cvsd {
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
    Ok(())
}

/// Runs our Hands-Free unit against a peer Audio Gateway with CVSD.
pub fn hands_free_connects_to_a_peer_audio_gateway(
    capabilities: HfpCapabilities,
) -> Result<(), String> {
    run_hands_free(capabilities, HfpCodec::Cvsd)
}

/// Runs our Hands-Free unit against a peer Audio Gateway that offers mSBC.
///
/// The session asserts the codec negotiation and the eSCO link, but does not
/// exchange PCM.
pub fn hands_free_negotiates_msbc_with_a_peer_audio_gateway(
    capabilities: HfpCapabilities,
) -> Result<(), String> {
    run_hands_free(capabilities, HfpCodec::Msbc)
}

fn run_hands_free(capabilities: HfpCapabilities, codec: HfpCodec) -> Result<(), String> {
    let expected = codec.audio_codec();
    let mut harness = HfpHarness::start(HfpRole::HandsFree, codec)?;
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

    if capabilities.audio_data && codec == HfpCodec::Cvsd {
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
    run_audio_gateway(capabilities, HfpCodec::Cvsd)
}

/// Runs our Audio Gateway against a peer Hands-Free unit that offers mSBC.
///
/// The session asserts the codec negotiation and the eSCO link, but does not
/// exchange PCM.
pub fn audio_gateway_negotiates_msbc_with_a_peer_hands_free(
    capabilities: HfpCapabilities,
) -> Result<(), String> {
    run_audio_gateway(capabilities, HfpCodec::Msbc)
}

fn run_audio_gateway(capabilities: HfpCapabilities, codec: HfpCodec) -> Result<(), String> {
    let expected = codec.audio_codec();
    let mut harness = HfpHarness::start(HfpRole::AudioGateway, codec)?;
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

    if capabilities.audio_data && codec == HfpCodec::Cvsd {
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
