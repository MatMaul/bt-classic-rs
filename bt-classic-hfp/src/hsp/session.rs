//! The role-neutral HSP state machine shared by both facades.

use bt_classic_core::{debug, info, warn};

use bt_classic_core::collections::Deque;
use bt_classic_core::{
    BdAddr, ChannelDirection, ConnHandle, Duration, Event, Instant, L2capAction, L2capEvent,
    LinkEvent, ScoLinkType, ScoParams, SecurityState, Status, sdp::SDP_PSM,
};
use bt_classic_rfcomm::{MAX_DATA_EVENT, RfcommEvent, RfcommSession};

use super::at::{AtCommand, AtParser};
use super::queue::ByteQueue;
use super::sdp::{self, Discovery, SdpAction, discovery};
use super::{AT_TX_CAPACITY, CONTROL_ACTIONS, HspAction, HspConfig, HspEvent, HspRole, HspState};
use crate::error::Error;
use bt_classic_core::pcm::{PcmBuffers, PcmRing};

pub(crate) type Rfcomm = crate::hfp::session::Rfcomm;

const PCM_SAMPLE_RATE: u64 = 8_000;

#[derive(Clone, Copy, Debug)]
enum ControlAction {
    Setup {
        handle: ConnHandle,
        params: ScoParams,
    },
    Accept {
        handle: ConnHandle,
        params: ScoParams,
    },
    Reject {
        handle: ConnHandle,
        reason: Status,
    },
    Disconnect {
        handle: ConnHandle,
    },
}

/// The source that [`Engine::poll_action`] would take next.
///
/// `poll_action` and `has_action` share this classification, so the probe can
/// never disagree with the action `poll_action` will consume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ActionKind {
    Control,
    Discovery,
    Audio,
    Rfcomm,
}

#[derive(Clone, Copy, Debug)]
enum RfcommStep {
    None,
    Incoming(u8),
    Opened(ConnHandle, u8),
    Data(usize),
    Closed(ConnHandle, u8, Status),
    Error(bt_classic_rfcomm::Error),
}

/// The shared HSP implementation.
pub(crate) struct Engine<'a, const SCO_PACKET: usize, const EVENTS: usize> {
    role: HspRole,
    config: HspConfig,
    discovery: Discovery,
    at: AtParser,
    at_tx: ByteQueue<AT_TX_CAPACITY>,
    now: Instant,
    handle: Option<ConnHandle>,
    addr: Option<BdAddr>,
    dlci: Option<u8>,
    sco_handle: Option<ConnHandle>,
    state: HspState,
    connect_requested: bool,
    listening: bool,
    awaiting_security: bool,
    security: SecurityState,
    session_active: bool,
    local_speaker_gain: u8,
    local_microphone_gain: u8,
    peer_speaker_gain: u8,
    peer_microphone_gain: u8,
    peer_volume_control: Option<bool>,
    tx_pcm: PcmRing<'a, u8>,
    rx_pcm: PcmRing<'a, u8>,
    tx_scratch: [u8; SCO_PACKET],
    next_audio: Option<Instant>,
    tx_underrun_reported: bool,
    rx_underrun_reported: bool,
    sco_pending: bool,
    control: Deque<ControlAction, CONTROL_ACTIONS>,
    events: Deque<HspEvent, EVENTS>,
    events_dropped: u32,
    protocol_errors: u32,
}

impl<'a, const SCO_PACKET: usize, const EVENTS: usize> Engine<'a, SCO_PACKET, EVENTS> {
    pub(crate) fn new(
        role: HspRole,
        config: HspConfig,
        pcm: PcmBuffers<'a, u8>,
    ) -> Result<Self, Error> {
        config.validate()?;
        let (tx_pcm, rx_pcm) = pcm.into_parts();
        Ok(Self {
            role,
            config,
            discovery: match role {
                HspRole::Headset => discovery(),
                HspRole::AudioGateway => sdp::discovery_for_audio_gateway(),
            },
            at: AtParser::new(),
            at_tx: ByteQueue::new(),
            now: Instant::ZERO,
            handle: None,
            addr: None,
            dlci: None,
            sco_handle: None,
            state: HspState::Idle,
            connect_requested: false,
            listening: false,
            awaiting_security: false,
            security: SecurityState::NONE,
            session_active: false,
            local_speaker_gain: config.speaker_gain,
            local_microphone_gain: config.microphone_gain,
            peer_speaker_gain: config.speaker_gain,
            peer_microphone_gain: config.microphone_gain,
            peer_volume_control: None,
            tx_pcm: PcmRing::new(tx_pcm),
            rx_pcm: PcmRing::new(rx_pcm),
            tx_scratch: [0; SCO_PACKET],
            next_audio: None,
            tx_underrun_reported: false,
            rx_underrun_reported: false,
            sco_pending: false,
            control: Deque::new(),
            events: Deque::new(),
            events_dropped: 0,
            protocol_errors: 0,
        })
    }

    #[must_use]
    pub(crate) const fn role(&self) -> HspRole {
        self.role
    }

    #[must_use]
    pub(crate) const fn config(&self) -> HspConfig {
        self.config
    }

    #[must_use]
    pub(crate) const fn state(&self) -> HspState {
        self.state
    }

    pub(crate) const fn handle(&self) -> Option<ConnHandle> {
        self.handle
    }

    pub(crate) const fn dlci(&self) -> Option<u8> {
        self.dlci
    }

    #[must_use]
    pub(crate) const fn is_connected(&self) -> bool {
        self.dlci.is_some()
    }

    #[must_use]
    pub(crate) const fn is_audio_active(&self) -> bool {
        self.sco_handle.is_some()
    }

    #[must_use]
    pub(crate) const fn is_listening(&self) -> bool {
        self.listening
    }

    #[must_use]
    pub(crate) const fn speaker_gain(&self) -> u8 {
        self.local_speaker_gain
    }

    #[must_use]
    pub(crate) const fn microphone_gain(&self) -> u8 {
        self.local_microphone_gain
    }

    #[must_use]
    pub(crate) const fn peer_gains(&self) -> (u8, u8) {
        (self.peer_speaker_gain, self.peer_microphone_gain)
    }

    pub(crate) const fn peer_volume_control(&self) -> Option<bool> {
        self.peer_volume_control
    }

    #[must_use]
    pub(crate) const fn events_dropped(&self) -> u32 {
        self.events_dropped
    }

    #[must_use]
    pub(crate) const fn protocol_errors(&self) -> u32 {
        self.protocol_errors
    }

    #[must_use]
    pub(crate) const fn buffered_samples(&self) -> usize {
        self.tx_pcm.len()
    }

    // ---- Role commands -------------------------------------------------

    pub(crate) fn listen<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        now: Instant,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        self.now = now;
        if !matches!(
            self.state,
            HspState::Idle
                | HspState::WaitingForLink
                | HspState::WaitingForSecurity
                | HspState::Listening
        ) {
            return Err(Error::UnexpectedState);
        }
        self.listening = true;
        if self.handle.is_some() {
            if !self.security_satisfied() {
                self.require_security();
                return Ok(());
            }
            self.link_ready(rfcomm)?;
        } else {
            self.state = HspState::WaitingForLink;
        }
        Ok(())
    }

    /// Opens the service-level connection to the peer.
    ///
    /// A Headset discovers the Audio Gateway's record and opens the RFCOMM DLC
    /// on its server channel. An Audio Gateway discovers the peer's Headset
    /// record and opens the DLC to it, which is how a phone starts the SLC when
    /// the headset does not.
    pub(crate) fn connect(&mut self, now: Instant, addr: BdAddr) -> Result<(), Error> {
        self.now = now;
        if !matches!(
            self.state,
            HspState::Idle
                | HspState::WaitingForLink
                | HspState::WaitingForSecurity
                | HspState::Listening
        ) {
            return Err(Error::UnexpectedState);
        }
        self.addr = Some(addr);
        self.connect_requested = true;
        match self.handle {
            Some(handle) => {
                if !self.security_satisfied() {
                    self.require_security();
                    return Ok(());
                }
                self.connect_requested = false;
                self.begin_discovery(handle)
            }
            None => {
                self.state = HspState::WaitingForLink;
                Ok(())
            }
        }
    }

    pub(crate) fn ring(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if self.role != HspRole::AudioGateway || !self.is_connected() {
            return Err(Error::UnexpectedState);
        }
        self.queue_at(b"RING\r")?;
        Ok(())
    }

    pub(crate) fn press_button(&mut self, now: Instant, duration: u8) -> Result<(), Error> {
        self.now = now;
        if !self.is_connected() {
            return Err(Error::UnexpectedState);
        }
        let mut buffer = [0u8; 16];
        let len = format_ckpd(duration, &mut buffer);
        self.queue_at(&buffer[..len])?;
        Ok(())
    }

    pub(crate) fn answer(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        match self.role {
            HspRole::Headset => self.press_button(now, 200),
            HspRole::AudioGateway => self.start_audio(),
        }
    }

    pub(crate) fn hang_up(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if self.role == HspRole::Headset && self.is_connected() {
            let _ = self.press_button(now, 200);
        }
        self.stop_audio()
    }

    pub(crate) fn set_speaker_gain(&mut self, now: Instant, gain: u8) -> Result<(), Error> {
        self.now = now;
        if gain > 15 || !self.is_connected() {
            return Err(Error::UnexpectedState);
        }
        self.local_speaker_gain = gain;
        let mut buffer = [0u8; 16];
        let len = match self.role {
            HspRole::Headset => format_gain(b"AT+VGS=", gain, &mut buffer),
            HspRole::AudioGateway => format_gain(b"+VGS=", gain, &mut buffer),
        };
        self.queue_at(&buffer[..len])?;
        Ok(())
    }

    pub(crate) fn set_microphone_gain(&mut self, now: Instant, gain: u8) -> Result<(), Error> {
        self.now = now;
        if gain > 15 || !self.is_connected() {
            return Err(Error::UnexpectedState);
        }
        self.local_microphone_gain = gain;
        let mut buffer = [0u8; 16];
        let len = match self.role {
            HspRole::Headset => format_gain(b"AT+VGM=", gain, &mut buffer),
            HspRole::AudioGateway => format_gain(b"+VGM=", gain, &mut buffer),
        };
        self.queue_at(&buffer[..len])?;
        Ok(())
    }

    pub(crate) fn disconnect<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        now: Instant,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        self.now = now;
        if let Some(handle) = self.handle {
            self.discovery.abort(handle);
        }
        if self.sco_handle.is_some() {
            self.stop_audio()?;
        }
        let result = rfcomm.disconnect(now);
        self.dlci = None;
        if self.session_active {
            self.session_active = false;
            self.state = HspState::Disconnecting;
            if let Some(handle) = self.handle {
                self.emit(HspEvent::Disconnected {
                    handle,
                    reason: Status::CONNECTION_TERMINATED_BY_LOCAL_HOST,
                });
            }
        } else {
            self.state = HspState::Idle;
        }
        match result {
            Ok(()) => Ok(()),
            Err(bt_classic_rfcomm::Error::UnexpectedState)
            | Err(bt_classic_rfcomm::Error::NotFound) => Ok(()),
            Err(error) => Err(Error::Rfcomm(error)),
        }
    }

    // ---- PCM -----------------------------------------------------------

    pub(crate) fn write_pcm(&mut self, samples: &[i8]) -> Result<usize, Error> {
        let mut written = 0;
        for &sample in samples {
            if self.tx_pcm.push_back(sample as u8).is_err() {
                break;
            }
            written += 1;
        }
        if written > 0 {
            self.tx_underrun_reported = false;
        }
        if written < samples.len() {
            warn!(
                "hsp",
                "pcm overrun",
                dec("frames", (samples.len() - written) as u32)
            );
            if let Some(handle) = self.handle {
                self.emit(HspEvent::PcmOverrun {
                    handle,
                    frames: samples.len() - written,
                });
            }
        }
        Ok(written)
    }

    #[must_use]
    pub(crate) fn read_pcm(&mut self, out: &mut [i8]) -> usize {
        let mut read = 0;
        while read < out.len() {
            match self.rx_pcm.pop_front() {
                Some(byte) => {
                    out[read] = byte as i8;
                    read += 1;
                }
                None => break,
            }
        }
        if read < out.len() && self.is_audio_active() && !self.rx_underrun_reported {
            self.rx_underrun_reported = true;
            warn!(
                "hsp",
                "pcm underrun",
                dec("frames", (out.len() - read) as u32)
            );
            if let Some(handle) = self.handle {
                self.emit(HspEvent::PcmUnderrun {
                    handle,
                    frames: out.len() - read,
                });
            }
        }
        read
    }

    // ---- Polling -------------------------------------------------------

    pub(crate) fn poll_action<
        'b,
        const D: usize,
        const T: usize,
        const R: usize,
        const E: usize,
    >(
        &'b mut self,
        rfcomm: &'b mut RfcommSession<D, T, R, E>,
    ) -> Option<HspAction<'b>> {
        match self.next_action_kind(rfcomm)? {
            ActionKind::Control => {
                let action = self.control.pop_front()?;
                Some(match action {
                    ControlAction::Setup { handle, params } => {
                        HspAction::SetupSco { handle, params }
                    }
                    ControlAction::Accept { handle, params } => {
                        HspAction::AcceptSco { handle, params }
                    }
                    ControlAction::Reject { handle, reason } => {
                        HspAction::RejectSco { handle, reason }
                    }
                    ControlAction::Disconnect { handle } => HspAction::DisconnectSco { handle },
                })
            }
            ActionKind::Discovery => {
                let action = self.discovery.pop_action()?;
                Some(HspAction::L2cap(match action {
                    SdpAction::Connect(handle) => L2capAction::SdpConnect { handle },
                    SdpAction::Search(handle) => L2capAction::SdpSearch {
                        handle,
                        pattern: self.discovery.pattern(),
                        attributes: self.discovery.attributes(),
                        max_bytes: self.config.sdp_max_bytes,
                    },
                    SdpAction::Continue(handle) => L2capAction::SdpContinue { handle },
                    SdpAction::Disconnect(handle) => L2capAction::SdpDisconnect { handle },
                }))
            }
            ActionKind::Audio => self.take_audio(),
            ActionKind::Rfcomm => rfcomm.poll_action().map(HspAction::L2cap),
        }
    }

    /// Returns whether [`Self::poll_action`] would produce an action.
    ///
    /// Like `poll_action`, this flushes queued AT output and reports a pending
    /// audio underrun. It exists so a caller multiplexing two engines over one
    /// shared session can pick the engine to poll without borrowing the
    /// session twice.
    #[must_use]
    pub(crate) fn has_action<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> bool {
        self.next_action_kind(rfcomm).is_some()
    }

    /// Classifies the next action without consuming it.
    ///
    /// This is the single source of truth shared by [`Self::poll_action`] and
    /// [`Self::has_action`], including the pacing underrun side effect.
    fn next_action_kind<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Option<ActionKind> {
        self.flush_at(rfcomm);

        if !self.control.is_empty() {
            return Some(ActionKind::Control);
        }
        if self.discovery.has_action() {
            return Some(ActionKind::Discovery);
        }
        if self.audio_due() {
            if !self.tx_pcm.is_empty() {
                return Some(ActionKind::Audio);
            }
            self.note_audio_underrun();
        }
        if rfcomm.has_action() {
            Some(ActionKind::Rfcomm)
        } else {
            None
        }
    }

    pub(crate) fn poll_event(&mut self) -> Option<HspEvent> {
        self.events.pop_front()
    }

    pub(crate) fn emit_rfcomm_error(&mut self, error: bt_classic_rfcomm::Error) {
        self.emit(HspEvent::Error(Error::Rfcomm(error)));
    }

    pub(crate) fn handle_core_event<
        const D: usize,
        const T: usize,
        const R: usize,
        const E: usize,
    >(
        &mut self,
        now: Instant,
        event: &Event<'_>,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        self.now = now;
        if let Some(link) = event.link() {
            return match link {
                LinkEvent::Connected { handle, addr } => self.on_connected(handle, addr, rfcomm),
                LinkEvent::Disconnected { handle, reason } => self.on_disconnected(handle, reason),
                LinkEvent::SecurityState { handle, state } => {
                    self.on_security(handle, state, rfcomm)
                }
                LinkEvent::SecurityRequired {
                    handle,
                    requirements,
                } => {
                    self.awaiting_security = true;
                    self.emit(HspEvent::SecurityRequired {
                        handle,
                        requirements,
                    });
                    Ok(())
                }
            };
        }
        match event {
            Event::ScoConnectionRequest { addr, link_type } => {
                return self.on_sco_request(*addr, *link_type);
            }
            Event::ScoConnected {
                handle,
                acl_handle,
                addr,
                link_type,
            } => {
                self.on_sco_connected(*handle, *acl_handle, *addr, *link_type);
                return Ok(());
            }
            Event::ScoConnectionFailed { addr, status } => {
                self.on_sco_failed(*addr, *status);
                return Ok(());
            }
            Event::ScoDisconnected { handle, reason } => {
                self.on_sco_disconnected(*handle, *reason);
                return Ok(());
            }
            Event::ScoData {
                handle,
                packet_status,
                data,
            } => {
                self.on_sco_data(*handle, *packet_status, data);
                return Ok(());
            }
            Event::ScoTxReady { .. } => return Ok(()),
            _ => {}
        }
        if self.is_sdp_input(event) {
            match sdp::handle_input(&mut self.discovery, event, self.role) {
                Ok(Some(info)) => {
                    self.peer_volume_control = Some(info.volume_control);
                    if let Some(handle) = self.handle
                        && self.dlci.is_none()
                    {
                        let channel = info.server_channel.unwrap_or(self.config.server_channel);
                        self.begin_rfcomm(handle, channel, rfcomm)?;
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    self.emit(HspEvent::Error(error));
                    return Err(error);
                }
            }
            return Ok(());
        }

        Ok(())
    }

    pub(crate) fn handle_timeout(&mut self, now: Instant) {
        self.now = now;
    }

    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        if self.sco_handle.is_some() {
            self.next_audio
        } else {
            None
        }
    }

    // ---- Link handling -------------------------------------------------

    fn on_connected<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        handle: ConnHandle,
        addr: BdAddr,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        self.handle = Some(handle);
        self.addr = Some(addr);
        self.session_active = false;
        if !self.security_satisfied() {
            self.require_security();
            return Ok(());
        }
        self.link_ready(rfcomm)
    }

    fn on_disconnected(&mut self, handle: ConnHandle, reason: Status) -> Result<(), Error> {
        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        let acl = self.handle.unwrap_or(handle);
        let audio = self.sco_handle.is_some();
        let session_active = self.session_active;
        if audio {
            info!(
                "hsp",
                "audio down",
                u16("handle", acl.raw()),
                text("link lost")
            );
            self.emit(HspEvent::AudioDisconnected { handle: acl });
        }
        if session_active {
            info!(
                "hsp",
                "slc closed",
                u16("handle", acl.raw()),
                u8("reason", reason.raw()),
                text("link lost")
            );
            self.emit(HspEvent::Disconnected {
                handle: acl,
                reason,
            });
        }
        self.reset_link();
        Ok(())
    }

    fn on_security<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        handle: ConnHandle,
        state: SecurityState,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        self.security = state;
        if self.awaiting_security && self.security_satisfied() {
            self.awaiting_security = false;
            self.link_ready(rfcomm)?;
        }
        Ok(())
    }

    fn link_ready<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        let Some(handle) = self.handle else {
            return Err(Error::UnexpectedState);
        };
        match self.role {
            HspRole::Headset => {
                if self.listening {
                    rfcomm.listen(self.now, handle, self.config.server_channel)?;
                    self.state = HspState::Listening;
                }
                if self.connect_requested {
                    self.connect_requested = false;
                    self.begin_discovery(handle)
                } else {
                    Ok(())
                }
            }
            HspRole::AudioGateway => {
                if self.listening {
                    rfcomm.listen(self.now, handle, self.config.server_channel)?;
                    self.state = HspState::Listening;
                }
                if self.connect_requested {
                    self.connect_requested = false;
                    self.begin_discovery(handle)
                } else {
                    Ok(())
                }
            }
        }
    }

    fn begin_discovery(&mut self, handle: ConnHandle) -> Result<(), Error> {
        self.state = HspState::Discovering;
        self.discovery.start(handle)?;
        Ok(())
    }

    fn begin_rfcomm<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        handle: ConnHandle,
        channel: u8,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        self.state = HspState::Connecting;
        rfcomm.connect(self.now, handle, channel)?;
        Ok(())
    }

    fn security_satisfied(&self) -> bool {
        match self.config.security {
            Some(requirements) => requirements.is_satisfied_by(self.security),
            None => true,
        }
    }

    fn require_security(&mut self) {
        self.state = HspState::WaitingForSecurity;
        if self.awaiting_security {
            return;
        }
        self.awaiting_security = true;
        warn!(
            "hsp",
            "security required",
            text("deferring until satisfied")
        );
        if let (Some(handle), Some(requirements)) = (self.handle, self.config.security) {
            self.emit(HspEvent::SecurityRequired {
                handle,
                requirements,
            });
        }
    }

    fn reset_link(&mut self) {
        self.discovery.reset();
        self.handle = None;
        self.addr = None;
        self.dlci = None;
        self.sco_handle = None;
        self.state = HspState::Idle;
        self.connect_requested = false;
        self.awaiting_security = false;
        self.security = SecurityState::NONE;
        self.session_active = false;
        self.peer_volume_control = None;
        self.at.reset();
        self.at_tx.clear();
        self.tx_pcm.clear();
        self.rx_pcm.clear();
        self.next_audio = None;
        self.tx_underrun_reported = false;
        self.rx_underrun_reported = false;
        self.sco_pending = false;
        self.control.clear();
    }

    // ---- RFCOMM and AT -------------------------------------------------

    fn is_sdp_input(&self, event: &Event<'_>) -> bool {
        if let Some(l2cap) = event.l2cap() {
            return match l2cap {
                L2capEvent::Closed { cid, .. } => self.discovery.cid() == Some(cid),
                L2capEvent::Opened { psm, direction, .. } => {
                    psm == SDP_PSM && direction == ChannelDirection::Outbound
                }
                _ => false,
            };
        }
        event.sdp().is_some()
    }

    fn rfcomm_step(event: RfcommEvent<'_>, data: &mut [u8; MAX_DATA_EVENT]) -> RfcommStep {
        match event {
            RfcommEvent::Connected { .. } => RfcommStep::None,
            RfcommEvent::Incoming { dlci, .. } => RfcommStep::Incoming(dlci),
            RfcommEvent::ChannelOpened { handle, dlci } => RfcommStep::Opened(handle, dlci),
            RfcommEvent::Data { data: bytes, .. } => {
                let len = bytes.len().min(MAX_DATA_EVENT);
                data[..len].copy_from_slice(&bytes[..len]);
                RfcommStep::Data(len)
            }
            RfcommEvent::Closed {
                handle,
                dlci,
                reason,
            } => RfcommStep::Closed(handle, dlci, reason),
            RfcommEvent::Credit { .. } => RfcommStep::None,
            RfcommEvent::Error(error) => RfcommStep::Error(error),
        }
    }

    // The explicit `loop` keeps the RFCOMM event borrow short enough to copy
    // its payload before the session is mutated again.
    #[allow(clippy::while_let_loop)]
    pub(crate) fn drain_rfcomm<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        now: Instant,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) {
        self.now = now;
        loop {
            let Some(event) = rfcomm.poll_event() else {
                break;
            };
            let mut data = [0u8; MAX_DATA_EVENT];
            match Self::rfcomm_step(event, &mut data) {
                RfcommStep::None => {}
                RfcommStep::Incoming(dlci) => {
                    if self.role == HspRole::AudioGateway || self.listening {
                        let _ = rfcomm.accept(now, dlci);
                    }
                }
                RfcommStep::Opened(handle, dlci) => self.on_slc_opened(handle, dlci),
                RfcommStep::Data(len) => self.handle_at_bytes(&data[..len]),
                RfcommStep::Closed(handle, dlci, reason) => {
                    self.on_rfcomm_closed(handle, dlci, reason)
                }
                RfcommStep::Error(error) => self.emit(HspEvent::Error(Error::Rfcomm(error))),
            }
        }
    }

    /// Dispatches one RFCOMM event without polling the session.
    pub(crate) fn handle_rfcomm_event(&mut self, now: Instant, event: RfcommEvent<'_>) {
        self.now = now;
        let mut data = [0u8; MAX_DATA_EVENT];
        match Self::rfcomm_step(event, &mut data) {
            RfcommStep::None | RfcommStep::Incoming(_) => {}
            RfcommStep::Opened(handle, dlci) => self.on_slc_opened(handle, dlci),
            RfcommStep::Data(len) => self.handle_at_bytes(&data[..len]),
            RfcommStep::Closed(handle, dlci, reason) => self.on_rfcomm_closed(handle, dlci, reason),
            RfcommStep::Error(error) => self.emit(HspEvent::Error(Error::Rfcomm(error))),
        }
    }

    fn on_slc_opened(&mut self, handle: ConnHandle, dlci: u8) {
        if self.handle.is_some() && self.handle != Some(handle) {
            return;
        }
        self.handle = Some(handle);
        self.dlci = Some(dlci);
        self.session_active = true;
        self.state = HspState::Connected;
        info!(
            "hsp",
            "slc established",
            u16("handle", handle.raw()),
            u8("dlci", dlci)
        );
        self.emit(HspEvent::ServiceLevelConnection { handle });
    }

    fn on_rfcomm_closed(&mut self, handle: ConnHandle, dlci: u8, reason: Status) {
        let is_data_dlc = self.dlci == Some(dlci);
        if !is_data_dlc && dlci != 0 {
            return;
        }
        self.dlci = None;
        self.at.reset();
        self.at_tx.clear();
        self.tx_pcm.clear();
        self.rx_pcm.clear();
        self.next_audio = None;

        let audio = self.sco_handle.take();
        if let Some(sco) = audio {
            let _ = self.push_control(ControlAction::Disconnect { handle: sco });
            self.emit(HspEvent::AudioDisconnected { handle });
        }

        if self.session_active {
            info!(
                "hsp",
                "slc closed",
                u8("dlci", dlci),
                u8("reason", reason.raw())
            );
            self.emit(HspEvent::Disconnected { handle, reason });
        }
        self.session_active = false;
        self.state = if self.role == HspRole::AudioGateway && self.listening {
            HspState::Listening
        } else {
            HspState::Idle
        };
    }

    fn handle_at_bytes(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            if let Some(command) = self.at.push(byte) {
                self.handle_at_command(command);
            }
        }
    }

    fn handle_at_command(&mut self, command: AtCommand) {
        match command {
            AtCommand::Ring => {
                if self.role == HspRole::Headset {
                    debug!("hsp", "ring", text("notifying the headset"));
                    if let Some(handle) = self.handle {
                        self.emit(HspEvent::Ring { handle });
                    }
                } else {
                    warn!("hsp", "ring ignored", text("audio gateway role"));
                }
            }
            AtCommand::Ckpd(duration) => {
                if self.role == HspRole::AudioGateway {
                    debug!("hsp", "ckpd", u8("duration", duration));
                    if let Some(handle) = self.handle {
                        self.emit(HspEvent::ButtonPressed { handle, duration });
                    }
                } else {
                    warn!("hsp", "ckpd ignored", text("headset role"));
                }
                let _ = self.queue_at(b"OK\r");
            }
            AtCommand::SpeakerGain { gain, command } => {
                self.peer_speaker_gain = gain;
                if command {
                    let _ = self.queue_at(b"OK\r");
                }
                if let Some(handle) = self.handle {
                    self.emit(HspEvent::Volume {
                        handle,
                        speaker: gain,
                        microphone: self.peer_microphone_gain,
                    });
                }
            }
            AtCommand::MicrophoneGain { gain, command } => {
                self.peer_microphone_gain = gain;
                if command {
                    let _ = self.queue_at(b"OK\r");
                }
                if let Some(handle) = self.handle {
                    self.emit(HspEvent::Volume {
                        handle,
                        speaker: self.peer_speaker_gain,
                        microphone: gain,
                    });
                }
            }
            AtCommand::Invalid => {
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                warn!("hsp", "at command invalid", text("answering ERROR"));
                let _ = self.queue_at(b"ERROR\r");
            }
            AtCommand::Overflow => {
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                warn!("hsp", "at line overflow");
            }
            AtCommand::Ok | AtCommand::Error | AtCommand::Unknown => {}
        }
    }

    fn queue_at(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.at_tx.push_slice(bytes).map_err(|_| Error::NoResources)
    }

    pub(crate) fn flush_at<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) {
        let Some(dlci) = self.dlci else {
            return;
        };
        // Emit one complete AT line per RFCOMM frame. BTstack's HSP parsers
        // read a single command or result from each packet, so appending a
        // second line behind one that is still waiting for credits makes it
        // silently ignore the second line.
        loop {
            let slice = self.at_tx.as_slice();
            if slice.is_empty() {
                break;
            }
            if !rfcomm.tx_is_empty(dlci) {
                break;
            }
            let Some(end) = slice.iter().position(|&byte| byte == b'\r') else {
                break;
            };
            let len = end + 1;
            match rfcomm.send(dlci, &slice[..len]) {
                Ok(()) => self.at_tx.remove_prefix(len),
                Err(_) => break,
            }
        }
    }

    // ---- Audio ---------------------------------------------------------

    fn start_audio(&mut self) -> Result<(), Error> {
        if !self.is_connected() {
            return Err(Error::UnexpectedState);
        }
        let Some(handle) = self.handle else {
            return Err(Error::UnexpectedState);
        };
        if self.sco_handle.is_some() || self.sco_pending {
            return Ok(());
        }
        self.sco_pending = true;
        self.push_control(ControlAction::Setup {
            handle,
            params: self.config.sco,
        })
    }

    fn stop_audio(&mut self) -> Result<(), Error> {
        if let Some(handle) = self.sco_handle.take() {
            self.next_audio = None;
            self.sco_pending = false;
            self.push_control(ControlAction::Disconnect { handle })?;
            if let Some(acl) = self.handle {
                self.emit(HspEvent::AudioDisconnected { handle: acl });
            }
        }
        Ok(())
    }

    fn on_sco_request(&mut self, addr: BdAddr, link_type: ScoLinkType) -> Result<(), Error> {
        let Some(handle) = self.handle else {
            return Ok(());
        };
        if self.addr.is_some() && self.addr != Some(addr) {
            return Ok(());
        }
        if !self.config.accept_sco || self.sco_handle.is_some() || self.sco_pending {
            warn!(
                "hsp",
                "audio request rejected",
                bool("accept_sco", self.config.accept_sco),
                bool("active", self.sco_handle.is_some())
            );
            return self.push_control(ControlAction::Reject {
                handle,
                reason: Status::CONNECTION_REJECTED_LIMITED_RESOURCES,
            });
        }
        let mut params = self.config.sco;
        params.link_type = link_type;
        self.sco_pending = true;
        self.push_control(ControlAction::Accept { handle, params })
    }

    fn on_sco_connected(
        &mut self,
        handle: ConnHandle,
        acl_handle: ConnHandle,
        addr: BdAddr,
        _link_type: ScoLinkType,
    ) {
        if self.sco_handle.is_some() || self.handle != Some(acl_handle) {
            return;
        }
        if self.addr.is_some() && self.addr != Some(addr) {
            return;
        }
        self.sco_handle = Some(handle);
        self.sco_pending = false;
        self.next_audio = Some(self.now);
        self.tx_underrun_reported = false;
        self.rx_underrun_reported = false;
        self.state = HspState::Audio;
        info!("hsp", "audio up", u16("handle", acl_handle.raw()));
        self.emit(HspEvent::AudioConnected { handle: acl_handle });
    }

    fn on_sco_failed(&mut self, addr: BdAddr, status: Status) {
        if self.addr.is_some() && self.addr != Some(addr) {
            return;
        }
        self.sco_pending = false;
        warn!("hsp", "audio setup failed", u8("status", status.raw()));
        self.emit(HspEvent::Error(Error::Status(status)));
    }

    fn on_sco_disconnected(&mut self, handle: ConnHandle, _reason: Status) {
        if self.sco_handle != Some(handle) {
            return;
        }
        self.sco_handle = None;
        self.next_audio = None;
        self.sco_pending = false;
        if self.state == HspState::Audio {
            self.state = HspState::Connected;
        }
        if let Some(acl) = self.handle {
            info!("hsp", "audio down", u16("handle", acl.raw()));
            self.emit(HspEvent::AudioDisconnected { handle: acl });
        }
    }

    fn on_sco_data(&mut self, handle: ConnHandle, packet_status: u8, data: &[u8]) {
        if self.sco_handle != Some(handle) || packet_status != 0 {
            return;
        }
        let mut dropped = 0;
        for &byte in data {
            if self.rx_pcm.push_back(byte).is_err() {
                dropped += 1;
            }
        }
        self.rx_underrun_reported = false;
        if dropped > 0 {
            warn!("hsp", "pcm rx overrun", dec("frames", dropped as u32));
            if let Some(acl) = self.handle {
                self.emit(HspEvent::PcmOverrun {
                    handle: acl,
                    frames: dropped,
                });
            }
        }
    }

    fn audio_due(&self) -> bool {
        if self.sco_handle.is_none() {
            return false;
        }
        let Some(deadline) = self.next_audio else {
            return false;
        };
        Instant::reached(self.now, deadline)
    }

    fn take_audio(&mut self) -> Option<HspAction<'_>> {
        let handle = self.sco_handle?;
        let packet_len = usize::from(self.config.sco_packet_len)
            .min(SCO_PACKET)
            .max(1);

        if self.tx_pcm.is_empty() {
            self.note_audio_underrun();
            return None;
        }

        let len = packet_len.min(self.tx_pcm.len());
        self.tx_pcm.copy_prefix(&mut self.tx_scratch[..len]);
        self.tx_pcm.remove_prefix(len);
        self.advance_audio(len);
        Some(HspAction::SendSco {
            handle,
            data: &self.tx_scratch[..len],
        })
    }

    fn note_audio_underrun(&mut self) {
        let packet_len = usize::from(self.config.sco_packet_len)
            .min(SCO_PACKET)
            .max(1);
        if !self.tx_underrun_reported {
            self.tx_underrun_reported = true;
            warn!("hsp", "pcm tx underrun", dec("frames", packet_len as u32));
            if let Some(handle) = self.handle {
                self.emit(HspEvent::PcmUnderrun {
                    handle,
                    frames: packet_len,
                });
            }
        }
        self.advance_audio(packet_len);
    }

    fn advance_audio(&mut self, samples: usize) {
        let micros = (samples as u64).saturating_mul(1_000_000) / PCM_SAMPLE_RATE;
        self.next_audio = Some(self.now.wrapping_add(Duration::from_micros(micros.max(1))));
    }

    // ---- Events --------------------------------------------------------

    fn emit(&mut self, event: HspEvent) {
        if self.events.push_back(event).is_err() {
            self.events_dropped = self.events_dropped.saturating_add(1);
            warn!(
                "hsp",
                "event queue full",
                dec("dropped", self.events_dropped)
            );
        }
    }

    fn push_control(&mut self, action: ControlAction) -> Result<(), Error> {
        self.control
            .push_back(action)
            .map_err(|_| Error::NoResources)
    }
}

fn format_ckpd(duration: u8, out: &mut [u8; 16]) -> usize {
    const PREFIX: &[u8] = b"AT+CKPD=";
    out[..PREFIX.len()].copy_from_slice(PREFIX);
    let mut offset = PREFIX.len();
    offset += write_decimal(duration, &mut out[offset..]);
    out[offset] = b'\r';
    offset + 1
}

fn format_gain(prefix: &[u8], gain: u8, out: &mut [u8; 16]) -> usize {
    out[..prefix.len()].copy_from_slice(prefix);
    let mut offset = prefix.len();
    offset += write_decimal(gain, &mut out[offset..]);
    out[offset] = b'\r';
    offset + 1
}

fn write_decimal(value: u8, out: &mut [u8]) -> usize {
    if value >= 100 {
        out[0] = b'0' + value / 100;
        out[1] = b'0' + (value / 10) % 10;
        out[2] = b'0' + value % 10;
        3
    } else if value >= 10 {
        out[0] = b'0' + value / 10;
        out[1] = b'0' + value % 10;
        2
    } else {
        out[0] = b'0' + value;
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_ckpd_and_gain_lines() {
        let mut buffer = [0u8; 16];
        let len = format_ckpd(200, &mut buffer);
        assert_eq!(&buffer[..len], b"AT+CKPD=200\r");

        let len = format_gain(b"AT+VGS=", 9, &mut buffer);
        assert_eq!(&buffer[..len], b"AT+VGS=9\r");

        let len = format_gain(b"+VGM=", 15, &mut buffer);
        assert_eq!(&buffer[..len], b"+VGM=15\r");
    }

    #[test]
    fn writes_decimal_values_without_padding() {
        let mut buffer = [0u8; 3];
        assert_eq!(write_decimal(0, &mut buffer), 1);
        assert_eq!(&buffer[..1], b"0");
        assert_eq!(write_decimal(10, &mut buffer), 2);
        assert_eq!(&buffer[..2], b"10");
        assert_eq!(write_decimal(255, &mut buffer), 3);
        assert_eq!(&buffer[..3], b"255");
    }
}
