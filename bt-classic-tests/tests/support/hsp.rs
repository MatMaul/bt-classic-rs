//! Shared harness for the live HSP interoperability tests.
//!
//! Each test spawns a peer that acts as an HSP Audio Gateway or Headset, drives
//! one of our [`HspHeadset`] or [`HspAudioGateway`] facades over a real HCI
//! link, and exercises SDP discovery, RFCOMM service-level setup, the AT
//! command exchange, SCO audio setup/teardown, and (against Bumble) PCM flow.
//!
//! The peer-independent bodies live here so the Bumble, BTstack, and Zephyr
//! suites all assert the same Rust-side behavior. Peer capabilities differ:
//! Bumble can carry PCM over the virtual SCO link, while BTstack and Zephyr
//! only expose the audio link's control plane in this harness.
#![allow(dead_code)]

use std::collections::VecDeque;
use std::os::unix::net::UnixStream;
use std::thread;
use std::time::{Duration as StdDuration, Instant as StdInstant};

use bt_classic_core::{
    BdAddr, ChannelId, ConnHandle, DefaultStack, Event as CoreEvent, Instant, PsmPolicy,
    ScanEnable, SdpConfig, StackConfig,
};
use bt_classic_hfp::Error as HspError;
use bt_classic_hfp::hsp::{
    DefaultHspAudioGateway, DefaultHspHeadset, HspAction, HspAudioGateway, HspConfig, HspEvent,
    HspFacade, HspHeadset, HspInput, HspRole,
};
use bt_classic_rfcomm::{PSM, RfcommAction};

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

impl HspCapabilities {
    /// Full control plane and bidirectional PCM.
    pub const FULL: Self = Self {
        peer_volume_control: true,
        audio_data: true,
    };

    /// Control plane plus the audio link, without PCM telemetry.
    pub const CONTROL_ONLY: Self = Self {
        peer_volume_control: true,
        audio_data: false,
    };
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
    pending_sco: VecDeque<(ConnHandle, Vec<u8>)>,
    pending_l2cap: VecDeque<(ChannelId, Vec<u8>)>,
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
            pending_sco: VecDeque::new(),
            pending_l2cap: VecDeque::new(),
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
            if let Some(input) = hsp_input(event) {
                device
                    .handle_core_event(now, input)
                    .map_err(|error| format!("the HSP profile rejected a core event: {error:?}"))?;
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

fn hsp_input<'a>(event: CoreEvent<'a>) -> Option<HspInput<'a>> {
    Some(match event {
        CoreEvent::Connected { handle, addr, .. } => HspInput::Connected { handle, addr },
        CoreEvent::Disconnected { handle, reason, .. } => HspInput::Disconnected { handle, reason },
        CoreEvent::L2capChannelRequest { handle, cid, psm } => {
            HspInput::L2capChannelRequest { handle, cid, psm }
        }
        CoreEvent::L2capChannelOpened {
            handle,
            cid,
            psm,
            mtu,
            direction,
        } => HspInput::L2capChannelOpened {
            handle,
            cid,
            psm,
            mtu,
            direction,
        },
        CoreEvent::L2capData { handle, cid, data } => HspInput::L2capData { handle, cid, data },
        CoreEvent::L2capChannelClosed {
            handle,
            cid,
            reason,
        } => HspInput::L2capChannelClosed {
            handle,
            cid,
            reason,
        },
        CoreEvent::L2capTxReady { cid } => HspInput::L2capTxReady { cid },
        CoreEvent::SecurityRequired {
            handle,
            requirements,
            ..
        } => HspInput::SecurityRequired {
            handle,
            requirements,
        },
        CoreEvent::SdpServiceRecord {
            handle,
            record_handle,
            attributes,
        } => HspInput::SdpServiceRecord {
            handle,
            record_handle,
            attributes,
        },
        CoreEvent::SdpComplete {
            handle,
            total_records,
        } => HspInput::SdpComplete {
            handle,
            total_records,
        },
        CoreEvent::SdpMore { handle } => HspInput::SdpMore { handle },
        CoreEvent::SdpError { handle, error } => HspInput::SdpError { handle, error },
        CoreEvent::ScoConnectionRequest { addr, link_type } => {
            HspInput::ScoConnectionRequest { addr, link_type }
        }
        CoreEvent::ScoConnected {
            handle,
            acl_handle,
            addr,
            link_type,
        } => HspInput::ScoConnected {
            handle,
            acl_handle,
            addr,
            link_type,
        },
        CoreEvent::ScoConnectionFailed { addr, status } => {
            HspInput::ScoConnectionFailed { addr, status }
        }
        CoreEvent::ScoDisconnected { handle, reason } => {
            HspInput::ScoDisconnected { handle, reason }
        }
        CoreEvent::ScoData {
            handle,
            packet_status,
            data,
        } => HspInput::ScoData {
            handle,
            packet_status,
            data,
        },
        CoreEvent::ScoTxReady { handle } => HspInput::ScoTxReady { handle },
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
    device: &mut Box<dyn HspDevice>,
    now: Instant,
    pending_sco: &mut VecDeque<(ConnHandle, Vec<u8>)>,
    pending_l2cap: &mut VecDeque<(ChannelId, Vec<u8>)>,
) -> Result<(), String> {
    while let Some(action) = device.poll_action() {
        match action {
            HspAction::SdpConnect { handle } => {
                let _ = link.stack.sdp_connect(now, handle);
            }
            HspAction::SdpSearch {
                handle,
                pattern,
                attributes,
                max_bytes,
            } => {
                let _ = link
                    .stack
                    .sdp_search_attributes(handle, pattern, attributes, max_bytes);
            }
            HspAction::SdpContinue { handle } => {
                let _ = link.stack.sdp_continue(handle);
            }
            HspAction::SdpDisconnect { handle } => {
                let _ = link.stack.sdp_disconnect(handle);
            }
            HspAction::Rfcomm(action) => apply_rfcomm(link, action, now, pending_l2cap)?,
            HspAction::SetupSco { handle, params } => {
                link.stack
                    .setup_sco(now, handle, params)
                    .map_err(|error| format!("cannot set up SCO audio: {error:?}"))?;
            }
            HspAction::AcceptSco { handle, params } => {
                link.stack
                    .accept_sco(now, handle, params)
                    .map_err(|error| format!("cannot accept SCO audio: {error:?}"))?;
            }
            HspAction::RejectSco { handle, reason } => {
                let _ = link.stack.reject_sco(handle, reason);
            }
            HspAction::SendSco { handle, data } => match link.stack.sco_send(handle, data) {
                Ok(()) | Err(bt_classic_core::Error::NotFound) => {}
                Err(bt_classic_core::Error::WouldBlock) => {
                    pending_sco.push_back((handle, data.to_vec()));
                }
                Err(error) => return Err(format!("cannot send SCO data: {error:?}")),
            },
            HspAction::DisconnectSco { handle } => {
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
    if capabilities.peer_volume_control {
        // The peer's own record must have advertised the attribute. This is
        // asserted on the Rust side via `peer_volume_control()`; nothing to do
        // here beyond keeping the capability visible in the test signature.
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
