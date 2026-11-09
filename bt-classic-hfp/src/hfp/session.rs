//! The role-neutral HFP state machine shared by both facades.

use bt_classic_core::{debug, info, warn};

use bt_classic_core::collections::Deque;
use bt_classic_core::{
    BdAddr, ChannelDirection, ConnHandle, Duration, Event, Instant, L2capAction, L2capEvent,
    LinkEvent, ScoLinkType, ScoParams, SecurityState, Status, sdp::SDP_PSM,
};
use bt_classic_rfcomm::{MAX_DATA_EVENT, RfcommEvent, RfcommSession};
use bt_classic_sbc::msbc::{MSBC_PACKET_LEN, MSBC_PCM_SAMPLES, MsbcDecoder, MsbcEncoder};

use super::at::{
    AtCommand, AtParser, IndicatorLayout, IndicatorValues, LineBuilder, PhoneNumber, push_line,
    push_response_line,
};
use super::sdp::{self, Discovery, SdpAction, discovery};
use super::{
    AT_TX_CAPACITY, AudioCodec, CONTROL_ACTIONS, CallState, HfpAction, HfpConfig, HfpEvent,
    HfpRole, HfpState, Indicators,
};
use crate::error::Error;
use crate::hsp::queue::ByteQueue;
use bt_classic_core::pcm::{PcmBuffers, PcmRing};

pub(crate) type Rfcomm = RfcommSession<2, 512, 512, 8>;

const HF_FEATURE_CODEC_NEGOTIATION: u32 = 1 << 7;
const AG_FEATURE_THREE_WAY: u32 = 1 << 0;
const AG_FEATURE_CODEC_NEGOTIATION: u32 = 1 << 9;

const CIND_TEST: &[u8] = b"+CIND: (\"service\",(0-1)),(\"call\",(0-1)),(\"callsetup\",(0-3)),(\"callheld\",(0-2)),(\"signal\",(0-5)),(\"roam\",(0-1)),(\"battchg\",(0-5))";
const CHLD_TEST: &[u8] = b"+CHLD: (0,1,2,3)";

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

/// The command the Hands-Free unit is waiting for a result on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HfPending {
    None,
    Brsf,
    Bac,
    CindTest,
    CindRead,
    Cmer,
    ChldTest,
    Clip,
    Ccwa,
    Nrec,
    Cmee,
    User,
}

/// The Audio Gateway command awaiting a result from the Hands-Free unit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AgAwait {
    None,
    Bcs(AudioCodec),
}

/// The shared HFP implementation.
pub(crate) struct Engine<'a, const SCO_PACKET: usize, const EVENTS: usize> {
    role: HfpRole,
    config: HfpConfig,
    discovery: Discovery,
    at: AtParser,
    at_tx: ByteQueue<AT_TX_CAPACITY>,
    now: Instant,
    handle: Option<ConnHandle>,
    addr: Option<BdAddr>,
    dlci: Option<u8>,
    sco_handle: Option<ConnHandle>,
    state: HfpState,
    connect_requested: bool,
    listening: bool,
    awaiting_security: bool,
    security: SecurityState,
    session_active: bool,
    slc_established: bool,
    peer_features: u32,
    peer_profile_version: u16,
    peer_chld: u8,
    peer_codecs: u16,
    indicator_layout: IndicatorLayout,
    indicator_mode: bool,
    peer_cli: bool,
    indicators: Indicators,
    call_state: CallState,
    hf_pending: HfPending,
    hf_optional_clip: bool,
    hf_optional_ccwa: bool,
    hf_optional_nrec: bool,
    hf_optional_cmee: bool,
    ag_await: AgAwait,
    local_speaker_gain: u8,
    local_microphone_gain: u8,
    peer_speaker_gain: u8,
    peer_microphone_gain: u8,
    selected_codec: AudioCodec,
    tx_pcm: PcmRing<'a, i16>,
    rx_pcm: PcmRing<'a, i16>,
    encoder: MsbcEncoder,
    decoder: MsbcDecoder,
    tx_pcm_scratch: [i16; MSBC_PCM_SAMPLES],
    rx_pcm_scratch: [i16; MSBC_PCM_SAMPLES],
    tx_scratch: [u8; SCO_PACKET],
    next_audio: Option<Instant>,
    tx_underrun_reported: bool,
    rx_underrun_reported: bool,
    sco_pending: bool,
    sco_setup_fallback: bool,
    control: Deque<ControlAction, CONTROL_ACTIONS>,
    events: Deque<HfpEvent, EVENTS>,
    events_dropped: u32,
    protocol_errors: u32,
}

impl<'a, const SCO_PACKET: usize, const EVENTS: usize> Engine<'a, SCO_PACKET, EVENTS> {
    pub(crate) fn new(
        role: HfpRole,
        config: HfpConfig,
        pcm: PcmBuffers<'a, i16>,
    ) -> Result<Self, Error> {
        config.validate()?;
        let (tx_pcm, rx_pcm) = pcm.into_parts();
        Ok(Self {
            role,
            config,
            discovery: match role {
                HfpRole::HandsFree => discovery(),
                HfpRole::AudioGateway => sdp::discovery_for_audio_gateway(),
            },
            at: AtParser::new(),
            at_tx: ByteQueue::new(),
            now: Instant::ZERO,
            handle: None,
            addr: None,
            dlci: None,
            sco_handle: None,
            state: HfpState::Idle,
            connect_requested: false,
            listening: false,
            awaiting_security: false,
            security: SecurityState::NONE,
            session_active: false,
            slc_established: false,
            peer_features: 0,
            peer_profile_version: 0,
            peer_chld: 0,
            peer_codecs: 1 << 1,
            indicator_layout: IndicatorLayout::DEFAULT,
            indicator_mode: false,
            peer_cli: false,
            indicators: Indicators::DEFAULT,
            call_state: CallState::Idle,
            hf_pending: HfPending::None,
            hf_optional_clip: false,
            hf_optional_ccwa: false,
            hf_optional_nrec: false,
            hf_optional_cmee: false,
            ag_await: AgAwait::None,
            local_speaker_gain: config.speaker_gain,
            local_microphone_gain: config.microphone_gain,
            peer_speaker_gain: config.speaker_gain,
            peer_microphone_gain: config.microphone_gain,
            selected_codec: AudioCodec::Cvsd,
            tx_pcm: PcmRing::new(tx_pcm),
            rx_pcm: PcmRing::new(rx_pcm),
            encoder: MsbcEncoder::new(),
            decoder: MsbcDecoder::new(),
            tx_pcm_scratch: [0; MSBC_PCM_SAMPLES],
            rx_pcm_scratch: [0; MSBC_PCM_SAMPLES],
            tx_scratch: [0; SCO_PACKET],
            next_audio: None,
            tx_underrun_reported: false,
            rx_underrun_reported: false,
            sco_pending: false,
            sco_setup_fallback: false,
            control: Deque::new(),
            events: Deque::new(),
            events_dropped: 0,
            protocol_errors: 0,
        })
    }

    #[must_use]
    pub(crate) const fn role(&self) -> HfpRole {
        self.role
    }

    #[must_use]
    pub(crate) const fn config(&self) -> HfpConfig {
        self.config
    }

    #[must_use]
    pub(crate) const fn state(&self) -> HfpState {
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
        self.slc_established
    }

    #[must_use]
    pub(crate) const fn is_listening(&self) -> bool {
        self.listening
    }

    #[must_use]
    pub(crate) const fn is_audio_active(&self) -> bool {
        self.sco_handle.is_some()
    }

    #[must_use]
    pub(crate) const fn codec(&self) -> AudioCodec {
        self.selected_codec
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

    #[must_use]
    pub(crate) const fn peer_features(&self) -> u32 {
        self.peer_features
    }

    #[must_use]
    pub(crate) const fn call_state(&self) -> CallState {
        self.call_state
    }

    #[must_use]
    pub(crate) const fn indicators(&self) -> Indicators {
        self.indicators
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

    pub(crate) fn listen(&mut self, now: Instant, rfcomm: &mut Rfcomm) -> Result<(), Error> {
        self.now = now;
        if !matches!(
            self.state,
            HfpState::Idle
                | HfpState::WaitingForLink
                | HfpState::WaitingForSecurity
                | HfpState::Listening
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
            self.state = HfpState::WaitingForLink;
        }
        Ok(())
    }

    /// Opens the service-level connection to the peer.
    ///
    /// A Hands-Free unit discovers the Audio Gateway's record and opens the
    /// RFCOMM DLC on its server channel. An Audio Gateway discovers the
    /// peer's Hands-Free record and opens the DLC to it, which is how a phone
    /// starts the SLC when the headset does not.
    pub(crate) fn connect(&mut self, now: Instant, addr: BdAddr) -> Result<(), Error> {
        self.now = now;
        if !matches!(
            self.state,
            HfpState::Idle
                | HfpState::WaitingForLink
                | HfpState::WaitingForSecurity
                | HfpState::Listening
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
                self.state = HfpState::WaitingForLink;
                Ok(())
            }
        }
    }

    pub(crate) fn ring(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if self.role != HfpRole::AudioGateway || !self.slc_established {
            return Err(Error::UnexpectedState);
        }
        self.send_line(b"RING")
    }

    pub(crate) fn incoming_call(
        &mut self,
        now: Instant,
        number: Option<PhoneNumber>,
    ) -> Result<(), Error> {
        self.now = now;
        if self.role != HfpRole::AudioGateway || !self.slc_established {
            return Err(Error::UnexpectedState);
        }
        self.set_indicators(CallState::Incoming.apply(self.indicators))?;
        if self.peer_cli {
            if let Some(number) = number {
                self.send_clip(&number)?;
            }
        }
        self.send_line(b"RING")
    }

    pub(crate) fn clip(&mut self, now: Instant, number: PhoneNumber) -> Result<(), Error> {
        self.now = now;
        if self.role != HfpRole::AudioGateway || !self.slc_established {
            return Err(Error::UnexpectedState);
        }
        if !self.peer_cli {
            return Err(Error::UnexpectedState);
        }
        self.send_clip(&number)
    }

    pub(crate) fn set_call_state(&mut self, now: Instant, state: CallState) -> Result<(), Error> {
        self.now = now;
        if self.role != HfpRole::AudioGateway || !self.slc_established {
            return Err(Error::UnexpectedState);
        }
        self.apply_call_state(state)
    }

    pub(crate) fn set_service(&mut self, now: Instant, value: u8) -> Result<(), Error> {
        self.now = now;
        self.set_indicator_field(IndicatorField::Service, value)
    }

    pub(crate) fn set_signal(&mut self, now: Instant, value: u8) -> Result<(), Error> {
        self.now = now;
        self.set_indicator_field(IndicatorField::Signal, value)
    }

    pub(crate) fn set_battery(&mut self, now: Instant, value: u8) -> Result<(), Error> {
        self.now = now;
        self.set_indicator_field(IndicatorField::Battery, value)
    }

    pub(crate) fn set_roam(&mut self, now: Instant, value: u8) -> Result<(), Error> {
        self.now = now;
        self.set_indicator_field(IndicatorField::Roam, value)
    }

    pub(crate) fn answer(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if !self.slc_established {
            return Err(Error::UnexpectedState);
        }
        match self.role {
            HfpRole::HandsFree => self.send_command(b"ATA", HfPending::User),
            HfpRole::AudioGateway => self.apply_call_state(CallState::Active),
        }
    }

    pub(crate) fn hang_up(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if !self.slc_established {
            return Err(Error::UnexpectedState);
        }
        match self.role {
            HfpRole::HandsFree => self.send_command(b"AT+CHUP", HfPending::User),
            HfpRole::AudioGateway => self.apply_call_state(CallState::Idle),
        }
    }

    pub(crate) fn dial(&mut self, now: Instant, number: PhoneNumber) -> Result<(), Error> {
        self.now = now;
        if self.role != HfpRole::HandsFree || !self.slc_established {
            return Err(Error::UnexpectedState);
        }
        let mut line = LineBuilder::new();
        line.push(b"ATD").map_err(|_| Error::NoResources)?;
        line.push(number.as_bytes())
            .map_err(|_| Error::NoResources)?;
        line.push(b";").map_err(|_| Error::NoResources)?;
        self.hf_pending = HfPending::User;
        self.send_built(&line)
    }

    pub(crate) fn redial(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if self.role != HfpRole::HandsFree || !self.slc_established {
            return Err(Error::UnexpectedState);
        }
        self.send_command(b"AT+BLDN", HfPending::User)
    }

    pub(crate) fn hold(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if self.role != HfpRole::HandsFree || !self.slc_established {
            return Err(Error::UnexpectedState);
        }
        self.send_u8_command(b"AT+CHLD=", 2, HfPending::User)
    }

    pub(crate) fn release(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if self.role != HfpRole::HandsFree || !self.slc_established {
            return Err(Error::UnexpectedState);
        }
        self.send_u8_command(b"AT+CHLD=", 0, HfPending::User)
    }

    pub(crate) fn start_audio(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if !self.slc_established {
            return Err(Error::UnexpectedState);
        }
        match self.role {
            HfpRole::AudioGateway => self.start_ag_audio(),
            HfpRole::HandsFree => self.start_hf_audio(),
        }
    }

    pub(crate) fn set_speaker_gain(&mut self, now: Instant, gain: u8) -> Result<(), Error> {
        self.now = now;
        if gain > 15 || !self.slc_established {
            return Err(Error::UnexpectedState);
        }
        self.local_speaker_gain = gain;
        match self.role {
            HfpRole::HandsFree => self.send_u8_command(b"AT+VGS=", gain, HfPending::User),
            HfpRole::AudioGateway => self.send_u8_report(b"+VGS: ", gain),
        }
    }

    pub(crate) fn set_microphone_gain(&mut self, now: Instant, gain: u8) -> Result<(), Error> {
        self.now = now;
        if gain > 15 || !self.slc_established {
            return Err(Error::UnexpectedState);
        }
        self.local_microphone_gain = gain;
        match self.role {
            HfpRole::HandsFree => self.send_u8_command(b"AT+VGM=", gain, HfPending::User),
            HfpRole::AudioGateway => self.send_u8_report(b"+VGM: ", gain),
        }
    }

    pub(crate) fn disconnect(&mut self, now: Instant, rfcomm: &mut Rfcomm) -> Result<(), Error> {
        self.now = now;
        if let Some(handle) = self.handle {
            self.discovery.abort(handle);
        }
        let _ = self.stop_audio();
        let result = rfcomm.disconnect(now);
        self.dlci = None;
        self.slc_established = false;
        if self.session_active {
            self.session_active = false;
            self.state = HfpState::Disconnecting;
            if let Some(handle) = self.handle {
                self.emit(HfpEvent::Disconnected {
                    handle,
                    reason: Status::CONNECTION_TERMINATED_BY_LOCAL_HOST,
                });
            }
        } else {
            self.state = HfpState::Idle;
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
            if self.tx_pcm.push_back(i16::from(sample) << 8).is_err() {
                break;
            }
            written += 1;
        }
        self.finish_write(written, samples.len());
        Ok(written)
    }

    pub(crate) fn write_pcm_i16(&mut self, samples: &[i16]) -> Result<usize, Error> {
        let mut written = 0;
        for &sample in samples {
            if self.tx_pcm.push_back(sample).is_err() {
                break;
            }
            written += 1;
        }
        self.finish_write(written, samples.len());
        Ok(written)
    }

    fn finish_write(&mut self, written: usize, total: usize) {
        if written > 0 {
            self.tx_underrun_reported = false;
        }
        if written < total {
            warn!(
                "hfp",
                "pcm overrun",
                dec("frames", (total - written) as u32)
            );
            if let Some(handle) = self.handle {
                self.emit(HfpEvent::PcmOverrun {
                    handle,
                    frames: total - written,
                });
            }
        }
    }

    #[must_use]
    pub(crate) fn read_pcm(&mut self, out: &mut [i8]) -> usize {
        let mut read = 0;
        while read < out.len() {
            match self.rx_pcm.pop_front() {
                Some(sample) => {
                    out[read] = (sample >> 8) as i8;
                    read += 1;
                }
                None => break,
            }
        }
        self.finish_read(read, out.len());
        read
    }

    #[must_use]
    pub(crate) fn read_pcm_i16(&mut self, out: &mut [i16]) -> usize {
        let mut read = 0;
        while read < out.len() {
            match self.rx_pcm.pop_front() {
                Some(sample) => {
                    out[read] = sample;
                    read += 1;
                }
                None => break,
            }
        }
        self.finish_read(read, out.len());
        read
    }

    fn finish_read(&mut self, read: usize, total: usize) {
        if read < total && self.is_audio_active() && !self.rx_underrun_reported {
            self.rx_underrun_reported = true;
            warn!("hfp", "pcm underrun", dec("frames", (total - read) as u32));
            if let Some(handle) = self.handle {
                self.emit(HfpEvent::PcmUnderrun {
                    handle,
                    frames: total - read,
                });
            }
        }
    }

    // ---- Polling -------------------------------------------------------

    pub(crate) fn poll_action<'b>(&'b mut self, rfcomm: &'b mut Rfcomm) -> Option<HfpAction<'b>> {
        match self.next_action_kind(rfcomm)? {
            ActionKind::Control => {
                let action = self.control.pop_front()?;
                Some(match action {
                    ControlAction::Setup { handle, params } => {
                        HfpAction::SetupSco { handle, params }
                    }
                    ControlAction::Accept { handle, params } => {
                        HfpAction::AcceptSco { handle, params }
                    }
                    ControlAction::Reject { handle, reason } => {
                        HfpAction::RejectSco { handle, reason }
                    }
                    ControlAction::Disconnect { handle } => HfpAction::DisconnectSco { handle },
                })
            }
            ActionKind::Discovery => {
                let action = self.discovery.pop_action()?;
                Some(HfpAction::L2cap(match action {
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
            ActionKind::Rfcomm => rfcomm.poll_action().map(HfpAction::L2cap),
        }
    }

    /// Returns whether [`Self::poll_action`] would produce an action.
    ///
    /// Like `poll_action`, this flushes queued AT output and reports a pending
    /// audio underrun. It exists so a caller multiplexing two engines over one
    /// shared session can pick the engine to poll without borrowing the
    /// session twice.
    #[must_use]
    pub(crate) fn has_action(&mut self, rfcomm: &mut Rfcomm) -> bool {
        self.next_action_kind(rfcomm).is_some()
    }

    /// Classifies the next action without consuming it.
    ///
    /// This is the single source of truth shared by [`Self::poll_action`] and
    /// [`Self::has_action`], including the pacing underrun side effect.
    fn next_action_kind(&mut self, rfcomm: &mut Rfcomm) -> Option<ActionKind> {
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

    pub(crate) fn poll_event(&mut self) -> Option<HfpEvent> {
        self.events.pop_front()
    }

    pub(crate) fn emit_rfcomm_error(&mut self, error: bt_classic_rfcomm::Error) {
        self.emit(HfpEvent::Error(Error::Rfcomm(error)));
    }

    pub(crate) fn handle_core_event(
        &mut self,
        now: Instant,
        event: &Event<'_>,
        rfcomm: &mut Rfcomm,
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
                    self.emit(HfpEvent::SecurityRequired {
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
                    if self.role == HfpRole::HandsFree {
                        self.peer_profile_version = info.profile_version;
                        self.peer_features = info.features;
                        if info.profile_version != 0
                            && info.profile_version <= sdp::HFP_VERSION_0_96
                        {
                            // HFP 0.96 gateways carry the AG features in
                            // SDP only; they cannot process `AT+BRSF`.
                            // A missing version is not enough to skip the
                            // exchange: some records use the AG service
                            // UUID in the profile descriptor list, and a
                            // gateway that rejects `AT+BRSF` is handled by
                            // the fallback in `on_hf_error`.
                            self.peer_features &= 0x1f;
                            debug!(
                                "hfp",
                                "sdp features masked",
                                dec("version", u32::from(info.profile_version)),
                                dec("features", self.peer_features)
                            );
                        }
                    }
                    if let Some(handle) = self.handle {
                        if self.dlci.is_none() {
                            let channel = info.server_channel.unwrap_or(self.config.server_channel);
                            self.begin_rfcomm(handle, channel, rfcomm)?;
                        }
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    self.emit(HfpEvent::Error(error));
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

    fn on_connected(
        &mut self,
        handle: ConnHandle,
        addr: BdAddr,
        rfcomm: &mut Rfcomm,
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
            self.emit(HfpEvent::AudioDisconnected { handle: acl });
        }
        if session_active {
            info!(
                "hfp",
                "slc closed",
                u16("handle", acl.raw()),
                u8("reason", reason.raw()),
                text("link lost")
            );
            self.emit(HfpEvent::Disconnected {
                handle: acl,
                reason,
            });
        }
        self.reset_link();
        Ok(())
    }

    fn on_security(
        &mut self,
        handle: ConnHandle,
        state: SecurityState,
        rfcomm: &mut Rfcomm,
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

    fn link_ready(&mut self, rfcomm: &mut Rfcomm) -> Result<(), Error> {
        let Some(handle) = self.handle else {
            return Err(Error::UnexpectedState);
        };
        match self.role {
            HfpRole::HandsFree => {
                if self.listening {
                    rfcomm.listen(self.now, handle, self.config.server_channel)?;
                    self.state = HfpState::Listening;
                }
                if self.connect_requested {
                    self.connect_requested = false;
                    self.begin_discovery(handle)
                } else {
                    Ok(())
                }
            }
            HfpRole::AudioGateway => {
                if self.listening {
                    rfcomm.listen(self.now, handle, self.config.server_channel)?;
                    self.state = HfpState::Listening;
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
        self.state = HfpState::Discovering;
        self.discovery.start(handle)?;
        Ok(())
    }

    fn begin_rfcomm(
        &mut self,
        handle: ConnHandle,
        channel: u8,
        rfcomm: &mut Rfcomm,
    ) -> Result<(), Error> {
        self.state = HfpState::Connecting;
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
        self.state = HfpState::WaitingForSecurity;
        if self.awaiting_security {
            return;
        }
        self.awaiting_security = true;
        warn!(
            "hfp",
            "security required",
            text("deferring until satisfied")
        );
        if let (Some(handle), Some(requirements)) = (self.handle, self.config.security) {
            self.emit(HfpEvent::SecurityRequired {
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
        self.state = HfpState::Idle;
        self.connect_requested = false;
        self.awaiting_security = false;
        self.security = SecurityState::NONE;
        self.session_active = false;
        self.slc_established = false;
        self.peer_features = 0;
        self.peer_profile_version = 0;
        self.peer_chld = 0;
        self.peer_codecs = 1 << 1;
        self.indicator_layout = IndicatorLayout::DEFAULT;
        self.indicator_mode = false;
        self.peer_cli = false;
        self.indicators = Indicators::DEFAULT;
        self.call_state = CallState::Idle;
        self.hf_pending = HfPending::None;
        self.hf_optional_clip = false;
        self.hf_optional_ccwa = false;
        self.hf_optional_nrec = false;
        self.hf_optional_cmee = false;
        self.ag_await = AgAwait::None;
        self.selected_codec = AudioCodec::Cvsd;
        self.at.reset();
        self.at_tx.clear();
        self.tx_pcm.clear();
        self.rx_pcm.clear();
        self.encoder.reset();
        self.decoder.reset();
        self.next_audio = None;
        self.tx_underrun_reported = false;
        self.rx_underrun_reported = false;
        self.sco_pending = false;
        self.sco_setup_fallback = false;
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
    pub(crate) fn drain_rfcomm(&mut self, now: Instant, rfcomm: &mut Rfcomm) {
        self.now = now;
        loop {
            let Some(event) = rfcomm.poll_event() else {
                break;
            };
            let mut data = [0u8; MAX_DATA_EVENT];
            match Self::rfcomm_step(event, &mut data) {
                RfcommStep::None => {}
                RfcommStep::Incoming(dlci) => {
                    if self.role == HfpRole::AudioGateway || self.listening {
                        let _ = rfcomm.accept(now, dlci);
                    }
                }
                RfcommStep::Opened(handle, dlci) => self.on_slc_opened(handle, dlci),
                RfcommStep::Data(len) => self.handle_at_bytes(&data[..len]),
                RfcommStep::Closed(handle, dlci, reason) => {
                    self.on_rfcomm_closed(handle, dlci, reason)
                }
                RfcommStep::Error(error) => self.emit(HfpEvent::Error(Error::Rfcomm(error))),
            }
        }
    }

    /// Dispatches one RFCOMM event without polling the session.
    ///
    /// A facade that owns a shared session routes events by DLCI and calls this
    /// method instead of [`Self::drain_rfcomm`].
    pub(crate) fn handle_rfcomm_event(&mut self, now: Instant, event: RfcommEvent<'_>) {
        self.now = now;
        let mut data = [0u8; MAX_DATA_EVENT];
        match Self::rfcomm_step(event, &mut data) {
            RfcommStep::None | RfcommStep::Incoming(_) => {}
            RfcommStep::Opened(handle, dlci) => self.on_slc_opened(handle, dlci),
            RfcommStep::Data(len) => self.handle_at_bytes(&data[..len]),
            RfcommStep::Closed(handle, dlci, reason) => self.on_rfcomm_closed(handle, dlci, reason),
            RfcommStep::Error(error) => self.emit(HfpEvent::Error(Error::Rfcomm(error))),
        }
    }

    fn on_slc_opened(&mut self, handle: ConnHandle, dlci: u8) {
        if self.handle.is_some() && self.handle != Some(handle) {
            return;
        }
        self.handle = Some(handle);
        self.dlci = Some(dlci);
        self.session_active = true;
        self.state = HfpState::Connecting;
        if self.role == HfpRole::HandsFree {
            let legacy_gateway = self.peer_profile_version != 0
                && self.peer_profile_version <= sdp::HFP_VERSION_0_96;
            let result = if legacy_gateway {
                // A 0.96 gateway cannot process `AT+BRSF`; its SDP features
                // already describe the same low bits.
                debug!("hfp", "slc step", text("legacy gateway, skipping AT+BRSF"));
                if self.codec_negotiation_supported() {
                    self.send_hf_codecs()
                } else {
                    self.send_cind_test()
                }
            } else {
                self.send_brsf()
            };
            if let Err(error) = result {
                self.emit(HfpEvent::Error(error));
            }
        }
    }

    fn on_rfcomm_closed(&mut self, handle: ConnHandle, dlci: u8, reason: Status) {
        let is_data_dlc = self.dlci == Some(dlci);
        if !is_data_dlc && dlci != 0 {
            return;
        }
        self.dlci = None;
        self.slc_established = false;
        self.hf_pending = HfPending::None;
        self.ag_await = AgAwait::None;
        self.at.reset();
        self.at_tx.clear();
        self.tx_pcm.clear();
        self.rx_pcm.clear();
        self.next_audio = None;
        self.encoder.reset();
        self.decoder.reset();

        let audio = self.sco_handle.take();
        if let Some(sco) = audio {
            let _ = self.push_control(ControlAction::Disconnect { handle: sco });
            self.emit(HfpEvent::AudioDisconnected { handle });
        }

        if self.session_active {
            info!(
                "hfp",
                "slc closed",
                u8("dlci", dlci),
                u8("reason", reason.raw())
            );
            self.emit(HfpEvent::Disconnected { handle, reason });
        }
        self.session_active = false;
        self.state = if self.role == HfpRole::AudioGateway && self.listening {
            HfpState::Listening
        } else {
            HfpState::Idle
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
            AtCommand::Invalid => {
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                warn!("hfp", "at command invalid", |line| {
                    line.text(if self.role == HfpRole::AudioGateway {
                        "answering ERROR"
                    } else {
                        "ignored"
                    });
                });
                if self.role == HfpRole::AudioGateway && self.dlci.is_some() {
                    let _ = self.send_line(b"ERROR");
                }
            }
            AtCommand::Overflow => {
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                warn!(
                    "hfp",
                    "at line overflow",
                    dec("errors", self.protocol_errors)
                );
            }
            _ => {}
        }

        match self.role {
            HfpRole::HandsFree => self.handle_hf_at(command),
            HfpRole::AudioGateway => self.handle_ag_at(command),
        }
    }

    fn handle_hf_at(&mut self, command: AtCommand) {
        match command {
            AtCommand::Ok => self.on_hf_ok(),
            AtCommand::Error | AtCommand::CmeError(_) => self.on_hf_error(),
            AtCommand::BrsfReport(features) => self.peer_features = features,
            AtCommand::CindTestReport(layout) => self.indicator_layout = layout,
            AtCommand::CindValuesReport(values) => {
                let indicators = self.indicators_from_values(values);
                self.apply_indicators(indicators);
            }
            AtCommand::ChldReport(actions) => self.peer_chld = actions,
            AtCommand::Ciev(index, value) => self.apply_ciev(index, value),
            AtCommand::SpeakerGainReport(gain) => {
                self.peer_speaker_gain = gain;
                self.emit_volume();
            }
            AtCommand::MicrophoneGainReport(gain) => {
                self.peer_microphone_gain = gain;
                self.emit_volume();
            }
            AtCommand::Ring => {
                if let Some(handle) = self.handle {
                    self.emit(HfpEvent::Ring { handle });
                }
            }
            AtCommand::ClipReport(number) | AtCommand::CcwaReport(number) => {
                if let Some(handle) = self.handle {
                    self.emit(HfpEvent::Clip { handle, number });
                }
            }
            AtCommand::BacReport(mask) => self.peer_codecs = mask,
            AtCommand::BcsReport(id) => {
                let codec =
                    AudioCodec::from_id(id).filter(|codec| self.config.codecs.supports(*codec));
                if let Some(codec) = codec {
                    debug!("hfp", "codec confirmed", u8("codec", id));
                    self.select_codec_state(codec);
                    self.sco_pending = true;
                    let _ = self.send_u8_command(b"AT+BCS=", id, HfPending::User);
                } else {
                    // The Audio Gateway suggested a codec we do not support
                    // (or one this implementation does not know). Re-advertise
                    // our codec list so it can choose again.
                    warn!(
                        "hfp",
                        "codec unsupported",
                        u8("codec", id),
                        text("re-advertising")
                    );
                    if let Err(error) = self.send_hf_codecs() {
                        self.emit(HfpEvent::Error(error));
                    }
                }
            }
            // Commands an Audio Gateway may send to a Hands-Free unit.
            AtCommand::Bcc => {
                self.sco_pending = true;
                let _ = self.send_line(b"OK");
            }
            AtCommand::Bac(mask) => {
                self.peer_codecs = mask;
                let _ = self.send_line(b"OK");
            }
            AtCommand::Bcs(id) => {
                if let Some(codec) = AudioCodec::from_id(id) {
                    self.select_codec_state(codec);
                    let _ = self.send_line(b"OK");
                } else {
                    warn!(
                        "hfp",
                        "codec unsupported",
                        u8("codec", id),
                        text("answering ERROR")
                    );
                    let _ = self.send_line(b"ERROR");
                }
            }
            AtCommand::Invalid | AtCommand::Overflow => {}
            _ => {}
        }
    }

    fn handle_ag_at(&mut self, command: AtCommand) {
        match command {
            AtCommand::Ok => self.on_ag_ok(),
            AtCommand::Error | AtCommand::CmeError(_) => self.on_ag_error(),
            AtCommand::At => {
                let _ = self.send_line(b"OK");
            }
            AtCommand::Brsf(features) => {
                self.peer_features = features;
                let ag_features = u32::from(self.config.ag_features());
                let _ = self.send_u32_report(b"+BRSF: ", ag_features);
                let _ = self.send_line(b"OK");
            }
            AtCommand::CindTest => {
                let _ = self.send_line(CIND_TEST);
                let _ = self.send_line(b"OK");
            }
            AtCommand::CindRead => {
                let _ = self.send_cind_values();
                let _ = self.send_line(b"OK");
            }
            AtCommand::Cmer { indicators } => {
                self.indicator_mode = indicators;
                let _ = self.send_line(b"OK");
                self.mark_ag_established();
            }
            AtCommand::ChldTest => {
                let _ = self.send_line(CHLD_TEST);
                let _ = self.send_line(b"OK");
            }
            AtCommand::Chld(action) => {
                let _ = self.handle_chld(action);
                let _ = self.send_line(b"OK");
            }
            AtCommand::Clip(enabled) => {
                self.peer_cli = enabled;
                let _ = self.send_line(b"OK");
            }
            AtCommand::Ccwa(_) | AtCommand::Nrec(_) | AtCommand::Cmee(_) | AtCommand::Bia => {
                let _ = self.send_line(b"OK");
            }
            AtCommand::SpeakerGain(gain) => {
                self.peer_speaker_gain = gain;
                let _ = self.send_line(b"OK");
                self.emit_volume();
            }
            AtCommand::MicrophoneGain(gain) => {
                self.peer_microphone_gain = gain;
                let _ = self.send_line(b"OK");
                self.emit_volume();
            }
            AtCommand::Chup => {
                let _ = self.send_line(b"OK");
                let _ = self.apply_call_state(CallState::Idle);
            }
            AtCommand::Answer => {
                let _ = self.send_line(b"OK");
                let _ = self.apply_call_state(CallState::Active);
            }
            AtCommand::Dial(number) => {
                let _ = self.send_line(b"OK");
                if let Some(handle) = self.handle {
                    self.emit(HfpEvent::Dial { handle, number });
                }
                let _ = self.apply_call_state(CallState::Dialing);
            }
            AtCommand::Redial => {
                let _ = self.send_line(b"OK");
                if let Some(handle) = self.handle {
                    self.emit(HfpEvent::Redial { handle });
                }
                let _ = self.apply_call_state(CallState::Dialing);
            }
            AtCommand::Bcc => {
                if self.codec_negotiation_supported() {
                    let _ = self.send_line(b"OK");
                    self.sco_pending = true;
                    let codec = self.select_codec();
                    debug!("hfp", "codec offered", u8("codec", codec.id()));
                    if let Err(error) = self.send_u8_report(b"+BCS: ", codec.id()) {
                        self.sco_pending = false;
                        self.emit(HfpEvent::Error(error));
                    } else {
                        self.ag_await = AgAwait::Bcs(codec);
                    }
                } else {
                    warn!(
                        "hfp",
                        "codec negotiation unsupported",
                        text("rejecting AT+BCC")
                    );
                    let _ = self.send_line(b"ERROR");
                }
            }
            AtCommand::Bac(mask) => {
                self.peer_codecs = mask;
                let _ = self.send_line(b"OK");
                // The Hands-Free unit rejected the suggested codec and sent
                // its own list instead. Suggest again from the new list.
                if let AgAwait::Bcs(_) = self.ag_await {
                    self.ag_await = AgAwait::None;
                    let codec = self.select_codec();
                    self.sco_pending = true;
                    if let Err(error) = self.send_u8_report(b"+BCS: ", codec.id()) {
                        self.sco_pending = false;
                        self.emit(HfpEvent::Error(error));
                    } else {
                        self.ag_await = AgAwait::Bcs(codec);
                    }
                }
            }
            AtCommand::Bcs(id) => self.on_hf_confirmed_codec(id),
            AtCommand::Invalid | AtCommand::Overflow => {}
            AtCommand::Unsupported => {
                warn!("hfp", "at command unsupported", text("answering ERROR"));
                let _ = self.send_line(b"ERROR");
            }
            _ => {
                let _ = self.send_line(b"OK");
            }
        }
    }

    // ---- SLC -----------------------------------------------------------

    fn send_brsf(&mut self) -> Result<(), Error> {
        let features = u32::from(self.config.hf_features());
        self.send_u32_command(b"AT+BRSF=", features, HfPending::Brsf)
    }

    fn send_cind_test(&mut self) -> Result<(), Error> {
        self.send_command(b"AT+CIND=?", HfPending::CindTest)
    }

    fn send_cind_read(&mut self) -> Result<(), Error> {
        self.send_command(b"AT+CIND?", HfPending::CindRead)
    }

    fn send_cmer(&mut self) -> Result<(), Error> {
        self.send_command(b"AT+CMER=3,0,0,1", HfPending::Cmer)
    }

    fn send_chld_test(&mut self) -> Result<(), Error> {
        self.send_command(b"AT+CHLD=?", HfPending::ChldTest)
    }

    fn on_hf_ok(&mut self) {
        let pending = self.hf_pending;
        self.hf_pending = HfPending::None;
        let result = match pending {
            HfPending::Brsf => {
                if self.codec_negotiation_supported() {
                    self.send_hf_codecs()
                } else {
                    self.send_cind_test()
                }
            }
            HfPending::Bac => self.send_cind_test(),
            HfPending::CindTest => self.send_cind_read(),
            HfPending::CindRead => self.send_cmer(),
            HfPending::Cmer => {
                debug!(
                    "hfp",
                    "slc step",
                    bool("three_way", self.peer_features & AG_FEATURE_THREE_WAY != 0),
                    text("after AT+CMER")
                );
                if self.peer_features & AG_FEATURE_THREE_WAY != 0 {
                    self.send_chld_test()
                } else {
                    self.begin_hf_optional()
                }
            }
            HfPending::ChldTest
            | HfPending::Clip
            | HfPending::Ccwa
            | HfPending::Nrec
            | HfPending::Cmee => self.begin_hf_optional(),
            HfPending::None | HfPending::User => Ok(()),
        };
        if let Err(error) = result {
            self.emit(HfpEvent::Error(error));
        }
    }

    fn on_hf_error(&mut self) {
        let pending = self.hf_pending;
        self.hf_pending = HfPending::None;
        match pending {
            HfPending::Brsf => {
                // Some gateways reject `AT+BRSF` even though their SDP record
                // carries the features. Keep the SLC going with what SDP
                // reported instead of failing the whole session.
                warn!(
                    "hfp",
                    "brsf rejected",
                    dec("sdp_features", self.peer_features),
                    text("continuing the SLC")
                );
                let result = if self.codec_negotiation_supported() {
                    self.send_hf_codecs()
                } else {
                    self.send_cind_test()
                };
                if let Err(error) = result {
                    self.emit(HfpEvent::Error(error));
                }
            }
            HfPending::CindTest | HfPending::CindRead | HfPending::Cmer => {
                warn!("hfp", "slc step rejected", |line| {
                    line.text(match pending {
                        HfPending::CindTest => "AT+CIND=?",
                        HfPending::CindRead => "AT+CIND?",
                        _ => "AT+CMER",
                    });
                });
                self.emit(HfpEvent::Error(Error::Protocol));
            }
            HfPending::Bac => {
                // Codec negotiation is optional; keep building the SLC.
                debug!(
                    "hfp",
                    "codec negotiation rejected",
                    text("continuing with CVSD")
                );
                if let Err(error) = self.send_cind_test() {
                    self.emit(HfpEvent::Error(error));
                }
            }
            HfPending::ChldTest
            | HfPending::Clip
            | HfPending::Ccwa
            | HfPending::Nrec
            | HfPending::Cmee => {
                if let Err(error) = self.begin_hf_optional() {
                    self.emit(HfpEvent::Error(error));
                }
            }
            HfPending::None | HfPending::User => {}
        }
    }

    fn begin_hf_optional(&mut self) -> Result<(), Error> {
        if self.config.features.caller_id && !self.hf_optional_clip {
            self.hf_optional_clip = true;
            return self.send_command(b"AT+CLIP=1", HfPending::Clip);
        }
        if self.config.features.call_waiting
            && self.peer_features & AG_FEATURE_THREE_WAY != 0
            && !self.hf_optional_ccwa
        {
            self.hf_optional_ccwa = true;
            return self.send_command(b"AT+CCWA=1", HfPending::Ccwa);
        }
        if self.config.features.echo_cancel_noise_reduction && !self.hf_optional_nrec {
            self.hf_optional_nrec = true;
            return self.send_command(b"AT+NREC=0", HfPending::Nrec);
        }
        if self.config.features.extended_errors && !self.hf_optional_cmee {
            self.hf_optional_cmee = true;
            return self.send_command(b"AT+CMEE=1", HfPending::Cmee);
        }
        self.mark_hf_established();
        Ok(())
    }

    fn mark_hf_established(&mut self) {
        if self.slc_established {
            return;
        }
        self.slc_established = true;
        self.hf_pending = HfPending::None;
        self.state = HfpState::Connected;
        info!("hfp", "slc established", |line| {
            line.text("hands-free");
            if let Some(handle) = self.handle {
                line.u16("handle", handle.raw());
            }
        });
        debug!(
            "hfp",
            "feature negotiation",
            dec("peer", self.peer_features),
            dec("local", u32::from(self.config.hf_features()))
        );
        if let Some(handle) = self.handle {
            self.emit(HfpEvent::ServiceLevelConnection { handle });
        }
    }

    fn mark_ag_established(&mut self) {
        if !self.slc_established {
            self.slc_established = true;
            self.state = HfpState::Connected;
            info!("hfp", "slc established", |line| {
                line.text("audio gateway");
                if let Some(handle) = self.handle {
                    line.u16("handle", handle.raw());
                }
            });
            debug!(
                "hfp",
                "feature negotiation",
                dec("peer", self.peer_features),
                dec("local", u32::from(self.config.ag_features()))
            );
            // HFP 1.6 section 4.11.1: the Audio Gateway advertises the codecs
            // it accepts with `AT+BAC` once the SLC is up. BlueZ, BTstack, and
            // Zephyr all send it; a Hands-Free unit that needs the list before
            // it switches its audio path keeps decoding narrowband speech even
            // after a `+BCS` exchange, which sounds like noise when the host
            // then sends mSBC frames over a transparent link.
            if self.send_ag_codecs().is_err() {
                // The AT queue is bounded; a lost advertisement only costs the
                // peer's codec list, not the SLC.
                debug!("hfp", "codec list deferred", text("at queue full"));
            }
            if let Some(handle) = self.handle {
                self.emit(HfpEvent::ServiceLevelConnection { handle });
            }
        }
    }

    /// Advertises the Audio Gateway's codec list during SLC.
    fn send_ag_codecs(&mut self) -> Result<(), Error> {
        if !self.codec_negotiation_supported() {
            debug!("hfp", "codec list skipped", |line| {
                line.text(if self.config.codecs.msbc {
                    "peer lacks codec negotiation"
                } else {
                    "local wideband disabled"
                });
            });
            return Ok(());
        }
        let mut line = LineBuilder::new();
        line.push(b"AT+BAC=").map_err(|_| Error::NoResources)?;
        self.push_codec_list(&mut line, self.config.codecs.mask())?;
        self.send_built(&line)
    }

    /// Sends the Hands-Free unit's available codec list during SLC.
    fn send_hf_codecs(&mut self) -> Result<(), Error> {
        if !self.config.codecs.msbc || self.peer_features & AG_FEATURE_CODEC_NEGOTIATION == 0 {
            debug!(
                "hfp",
                "codec negotiation skipped",
                bool("local_msbc", self.config.codecs.msbc),
                bool(
                    "peer_supported",
                    self.peer_features & AG_FEATURE_CODEC_NEGOTIATION != 0,
                )
            );
            return Ok(());
        }
        let mut line = LineBuilder::new();
        line.push(b"AT+BAC=").map_err(|_| Error::NoResources)?;
        self.push_codec_list(&mut line, self.config.codecs.mask())?;
        self.hf_pending = HfPending::Bac;
        self.send_built(&line)
    }

    fn push_codec_list(&self, line: &mut LineBuilder, mask: u16) -> Result<(), Error> {
        let mut first = true;
        for id in 1..16u8 {
            if mask & (1 << id) == 0 {
                continue;
            }
            if !first {
                line.push_byte(b',').map_err(|_| Error::NoResources)?;
            }
            first = false;
            line.push_decimal(u32::from(id))
                .map_err(|_| Error::NoResources)?;
        }
        Ok(())
    }

    // ---- Indicators and call state -------------------------------------

    fn indicators_from_values(&self, values: IndicatorValues) -> Indicators {
        let mut indicators = self.indicators;
        let layout = self.indicator_layout;
        if let Some(value) = layout.service.and_then(|index| values.get(index)) {
            indicators.service = value;
        }
        if let Some(value) = layout.call.and_then(|index| values.get(index)) {
            indicators.call = value;
        }
        if let Some(value) = layout.call_setup.and_then(|index| values.get(index)) {
            indicators.call_setup = value;
        }
        if let Some(value) = layout.call_held.and_then(|index| values.get(index)) {
            indicators.call_held = value;
        }
        if let Some(value) = layout.signal.and_then(|index| values.get(index)) {
            indicators.signal = value;
        }
        if let Some(value) = layout.roam.and_then(|index| values.get(index)) {
            indicators.roam = value;
        }
        if let Some(value) = layout.battery.and_then(|index| values.get(index)) {
            indicators.battery = value;
        }
        indicators
    }

    fn apply_ciev(&mut self, index: u8, value: u8) {
        let mut indicators = self.indicators;
        let layout = self.indicator_layout;
        if layout.service == Some(index) {
            indicators.service = value;
        } else if layout.call == Some(index) {
            indicators.call = value;
        } else if layout.call_setup == Some(index) {
            indicators.call_setup = value;
        } else if layout.call_held == Some(index) {
            indicators.call_held = value;
        } else if layout.signal == Some(index) {
            indicators.signal = value;
        } else if layout.roam == Some(index) {
            indicators.roam = value;
        } else if layout.battery == Some(index) {
            indicators.battery = value;
        } else {
            return;
        }
        self.apply_indicators(indicators);
    }

    fn apply_indicators(&mut self, indicators: Indicators) {
        if indicators == self.indicators {
            return;
        }
        self.indicators = indicators;
        if let Some(handle) = self.handle {
            self.emit(HfpEvent::Indicators { handle, indicators });
        }
        let state = CallState::from_indicators(indicators);
        if state != self.call_state {
            self.call_state = state;
            info!("hfp", "call state", |line| {
                line.text(match state {
                    CallState::Idle => "idle",
                    CallState::Incoming => "incoming",
                    CallState::Dialing => "dialing",
                    CallState::Alerting => "alerting",
                    CallState::Active => "active",
                    CallState::Held => "held",
                    CallState::ActiveAndHeld => "active and held",
                });
            });
            if let Some(handle) = self.handle {
                self.emit(HfpEvent::CallState { handle, state });
            }
        }
    }

    fn set_indicators(&mut self, indicators: Indicators) -> Result<(), Error> {
        let old = self.indicators;
        if indicators == old {
            return Ok(());
        }
        if self.role == HfpRole::AudioGateway && self.indicator_mode && self.slc_established {
            if indicators.service != old.service {
                self.send_ciev(1, indicators.service)?;
            }
            if indicators.call != old.call {
                self.send_ciev(2, indicators.call)?;
            }
            if indicators.call_setup != old.call_setup {
                self.send_ciev(3, indicators.call_setup)?;
            }
            if indicators.call_held != old.call_held {
                self.send_ciev(4, indicators.call_held)?;
            }
            if indicators.signal != old.signal {
                self.send_ciev(5, indicators.signal)?;
            }
            if indicators.roam != old.roam {
                self.send_ciev(6, indicators.roam)?;
            }
            if indicators.battery != old.battery {
                self.send_ciev(7, indicators.battery)?;
            }
        }
        self.apply_indicators(indicators);
        Ok(())
    }

    fn set_indicator_field(&mut self, field: IndicatorField, value: u8) -> Result<(), Error> {
        if self.role != HfpRole::AudioGateway || !self.slc_established {
            return Err(Error::UnexpectedState);
        }
        let mut indicators = self.indicators;
        match field {
            IndicatorField::Service => indicators.service = value,
            IndicatorField::Signal => indicators.signal = value,
            IndicatorField::Battery => indicators.battery = value,
            IndicatorField::Roam => indicators.roam = value,
        }
        self.set_indicators(indicators)
    }

    fn apply_call_state(&mut self, state: CallState) -> Result<(), Error> {
        let indicators = state.apply(self.indicators);
        self.set_indicators(indicators)?;
        if self.call_state != state {
            self.call_state = state;
            if let Some(handle) = self.handle {
                self.emit(HfpEvent::CallState { handle, state });
            }
        }
        if matches!(state, CallState::Active | CallState::ActiveAndHeld) {
            self.start_ag_audio()?;
        } else {
            self.stop_audio()?;
        }
        Ok(())
    }

    fn handle_chld(&mut self, action: u8) -> Result<(), Error> {
        match action {
            0 => match self.call_state {
                CallState::ActiveAndHeld => self.apply_call_state(CallState::Active),
                CallState::Held => self.apply_call_state(CallState::Idle),
                _ => Ok(()),
            },
            1 => self.apply_call_state(CallState::Idle),
            2 => match self.call_state {
                CallState::Active => self.apply_call_state(CallState::Held),
                CallState::ActiveAndHeld => self.apply_call_state(CallState::Held),
                _ => Ok(()),
            },
            3 => match self.call_state {
                CallState::Held => self.apply_call_state(CallState::ActiveAndHeld),
                CallState::Active | CallState::ActiveAndHeld => {
                    self.apply_call_state(CallState::ActiveAndHeld)
                }
                _ => Ok(()),
            },
            _ => Ok(()),
        }
    }

    fn emit_volume(&mut self) {
        if let Some(handle) = self.handle {
            self.emit(HfpEvent::Volume {
                handle,
                speaker: self.peer_speaker_gain,
                microphone: self.peer_microphone_gain,
            });
        }
    }

    // ---- Output --------------------------------------------------------

    fn send_line(&mut self, bytes: &[u8]) -> Result<(), Error> {
        push_response_line(&mut self.at_tx, bytes).map_err(|_| Error::NoResources)?;
        Ok(())
    }

    fn send_command(&mut self, line: &[u8], pending: HfPending) -> Result<(), Error> {
        push_line(&mut self.at_tx, line).map_err(|_| Error::NoResources)?;
        self.hf_pending = pending;
        Ok(())
    }

    fn send_u8_command(
        &mut self,
        prefix: &[u8],
        value: u8,
        pending: HfPending,
    ) -> Result<(), Error> {
        let mut line = LineBuilder::new();
        line.push(prefix).map_err(|_| Error::NoResources)?;
        line.push_decimal(u32::from(value))
            .map_err(|_| Error::NoResources)?;
        self.hf_pending = pending;
        self.send_built(&line)
    }

    fn send_u32_command(
        &mut self,
        prefix: &[u8],
        value: u32,
        pending: HfPending,
    ) -> Result<(), Error> {
        let mut line = LineBuilder::new();
        line.push(prefix).map_err(|_| Error::NoResources)?;
        line.push_decimal(value).map_err(|_| Error::NoResources)?;
        self.hf_pending = pending;
        self.send_built(&line)
    }

    fn send_u8_report(&mut self, prefix: &[u8], value: u8) -> Result<(), Error> {
        let mut line = LineBuilder::new();
        line.push(prefix).map_err(|_| Error::NoResources)?;
        line.push_decimal(u32::from(value))
            .map_err(|_| Error::NoResources)?;
        self.send_built_response(&line)
    }

    fn send_u32_report(&mut self, prefix: &[u8], value: u32) -> Result<(), Error> {
        let mut line = LineBuilder::new();
        line.push(prefix).map_err(|_| Error::NoResources)?;
        line.push_decimal(value).map_err(|_| Error::NoResources)?;
        self.send_built_response(&line)
    }

    fn send_clip(&mut self, number: &PhoneNumber) -> Result<(), Error> {
        let mut line = LineBuilder::new();
        line.push(b"+CLIP: \"").map_err(|_| Error::NoResources)?;
        line.push(number.as_bytes())
            .map_err(|_| Error::NoResources)?;
        line.push(b"\",145").map_err(|_| Error::NoResources)?;
        self.send_built_response(&line)
    }

    fn send_cind_values(&mut self) -> Result<(), Error> {
        let mut line = LineBuilder::new();
        line.push(b"+CIND: ").map_err(|_| Error::NoResources)?;
        let values = [
            self.indicators.service,
            self.indicators.call,
            self.indicators.call_setup,
            self.indicators.call_held,
            self.indicators.signal,
            self.indicators.roam,
            self.indicators.battery,
        ];
        let mut first = true;
        for value in values {
            if !first {
                line.push_byte(b',').map_err(|_| Error::NoResources)?;
            }
            first = false;
            line.push_decimal(u32::from(value))
                .map_err(|_| Error::NoResources)?;
        }
        self.send_built_response(&line)
    }

    fn send_ciev(&mut self, index: u8, value: u8) -> Result<(), Error> {
        let mut line = LineBuilder::new();
        line.push(b"+CIEV: ").map_err(|_| Error::NoResources)?;
        line.push_decimal(u32::from(index))
            .map_err(|_| Error::NoResources)?;
        line.push_byte(b',').map_err(|_| Error::NoResources)?;
        line.push_decimal(u32::from(value))
            .map_err(|_| Error::NoResources)?;
        self.send_built_response(&line)
    }

    fn send_built(&mut self, line: &LineBuilder) -> Result<(), Error> {
        push_line(&mut self.at_tx, line.as_slice()).map_err(|_| Error::NoResources)?;
        Ok(())
    }

    fn send_built_response(&mut self, line: &LineBuilder) -> Result<(), Error> {
        push_response_line(&mut self.at_tx, line.as_slice()).map_err(|_| Error::NoResources)?;
        Ok(())
    }

    pub(crate) fn flush_at(&mut self, rfcomm: &mut Rfcomm) {
        let Some(dlci) = self.dlci else {
            return;
        };
        // Emit one complete AT line per RFCOMM frame. Appending a second line
        // while the first is still waiting for credits makes peers that parse
        // a single command per frame (Zephyr, for example) drop the second. A
        // response is framed as `<CR><LF>line<CR><LF>`; a command ends with a
        // single `<CR>`.
        loop {
            let slice = self.at_tx.as_slice();
            if slice.is_empty() {
                break;
            }
            if !rfcomm.tx_is_empty(dlci) {
                break;
            }
            let end = if let Some(rest) = slice.strip_prefix(b"\r\n") {
                match rest.windows(2).position(|pair| pair == b"\r\n") {
                    Some(index) => 2 + index + 2,
                    None => break,
                }
            } else {
                match slice.iter().position(|&byte| byte == b'\r') {
                    Some(index) => index + 1,
                    None => break,
                }
            };
            let len = end.min(slice.len());
            match rfcomm.send(dlci, &slice[..len]) {
                Ok(()) => self.at_tx.remove_prefix(len),
                Err(_) => {
                    debug!("hfp", "at line deferred", dec("len", len as u32));
                    break;
                }
            }
        }
    }

    // ---- Codec negotiation ---------------------------------------------

    fn codec_negotiation_supported(&self) -> bool {
        if !self.config.codecs.msbc {
            return false;
        }
        match self.role {
            HfpRole::HandsFree => self.peer_features & AG_FEATURE_CODEC_NEGOTIATION != 0,
            HfpRole::AudioGateway => self.peer_features & HF_FEATURE_CODEC_NEGOTIATION != 0,
        }
    }

    fn select_codec(&self) -> AudioCodec {
        if !self.codec_negotiation_supported() {
            return AudioCodec::Cvsd;
        }
        if self.peer_codecs & (1 << 2) != 0 {
            AudioCodec::Msbc
        } else {
            AudioCodec::Cvsd
        }
    }

    fn select_codec_state(&mut self, codec: AudioCodec) {
        info!("hfp", "codec selected", u8("codec", codec.id()));
        self.selected_codec = codec;
        self.encoder.reset();
        self.decoder.reset();
        self.tx_pcm.clear();
        self.rx_pcm.clear();
        self.next_audio = None;
        self.tx_underrun_reported = false;
        self.rx_underrun_reported = false;
    }

    fn sco_params(&self, codec: AudioCodec) -> ScoParams {
        match codec {
            AudioCodec::Cvsd => self.config.sco_cvsd,
            AudioCodec::Msbc => self.config.sco_msbc,
        }
    }

    // ---- Audio ---------------------------------------------------------

    fn start_ag_audio(&mut self) -> Result<(), Error> {
        if self.role != HfpRole::AudioGateway || !self.slc_established {
            return Err(Error::UnexpectedState);
        }
        if self.sco_handle.is_some() || self.sco_pending {
            return Ok(());
        }
        let Some(handle) = self.handle else {
            return Err(Error::UnexpectedState);
        };
        // Each call gets its own single legacy fallback, so a call that failed
        // after the fallback does not disarm it for the next one.
        self.sco_setup_fallback = false;
        self.sco_pending = true;
        if self.codec_negotiation_supported() {
            let codec = self.select_codec();
            match self.send_u8_report(b"+BCS: ", codec.id()) {
                Ok(()) => {
                    self.ag_await = AgAwait::Bcs(codec);
                    Ok(())
                }
                Err(error) => {
                    self.sco_pending = false;
                    Err(error)
                }
            }
        } else {
            self.select_codec_state(AudioCodec::Cvsd);
            self.push_control(ControlAction::Setup {
                handle,
                params: self.sco_params(AudioCodec::Cvsd),
            })
        }
    }

    fn start_hf_audio(&mut self) -> Result<(), Error> {
        if self.role != HfpRole::HandsFree || !self.slc_established {
            return Err(Error::UnexpectedState);
        }
        if self.sco_handle.is_some() || self.sco_pending {
            return Ok(());
        }
        self.sco_pending = true;
        if self.codec_negotiation_supported() {
            if let Err(error) = self.send_command(b"AT+BCC", HfPending::User) {
                self.sco_pending = false;
                return Err(error);
            }
        }
        Ok(())
    }

    fn on_ag_ok(&mut self) {
        let await_state = self.ag_await;
        self.ag_await = AgAwait::None;
        let result = match await_state {
            AgAwait::None => Ok(()),
            // Some peers answer `+BCS` with `OK` instead of `AT+BCS`. Accept
            // that as a confirmation so a tolerant Hands-Free unit still gets
            // audio.
            AgAwait::Bcs(codec) => self.open_codec_audio(codec),
        };
        if let Err(error) = result {
            self.emit(HfpEvent::Error(error));
        }
    }

    fn on_hf_confirmed_codec(&mut self, id: u8) {
        let awaited = match self.ag_await {
            AgAwait::Bcs(codec) => Some(codec),
            AgAwait::None => None,
        };
        let Some(expected) = awaited else {
            let _ = self.send_line(b"ERROR");
            return;
        };
        self.ag_await = AgAwait::None;
        match AudioCodec::from_id(id) {
            Some(codec) if codec == expected => {
                self.select_codec_state(codec);
                let _ = self.send_line(b"OK");
                self.sco_pending = true;
                if let Some(handle) = self.handle {
                    let params = self.sco_params(codec);
                    // The codec alone does not say which HCI command goes out:
                    // mSBC uses `Enhanced Setup Synchronous Connection` with
                    // explicit codec parameters, CVSD the legacy command, and
                    // the two fail differently on a controller.
                    info!(
                        "hfp",
                        "synchronous link setup",
                        u8("codec", codec.id()),
                        bool("enhanced", params.esco.is_some()),
                        u16("packet_type", params.packet_type)
                    );
                    if let Err(error) = self.push_control(ControlAction::Setup { handle, params }) {
                        self.sco_pending = false;
                        self.emit(HfpEvent::Error(error));
                    }
                }
            }
            _ => {
                warn!(
                    "hfp",
                    "codec confirm mismatch",
                    u8("expected", expected.id()),
                    u8("received", id),
                    text("falling back to CVSD")
                );
                let _ = self.send_line(b"ERROR");
                self.sco_pending = false;
                if let Err(error) = self.open_codec_audio(AudioCodec::Cvsd) {
                    self.emit(HfpEvent::Error(error));
                }
            }
        }
    }

    fn open_codec_audio(&mut self, codec: AudioCodec) -> Result<(), Error> {
        self.select_codec_state(codec);
        self.sco_pending = true;
        let Some(handle) = self.handle else {
            self.sco_pending = false;
            return Err(Error::UnexpectedState);
        };
        let params = self.sco_params(codec);
        info!(
            "hfp",
            "synchronous link setup",
            u8("codec", codec.id()),
            bool("enhanced", params.esco.is_some()),
            u16("packet_type", params.packet_type)
        );
        self.push_control(ControlAction::Setup { handle, params })
    }

    fn on_ag_error(&mut self) {
        let await_state = self.ag_await;
        self.ag_await = AgAwait::None;
        if matches!(await_state, AgAwait::Bcs(_)) {
            warn!("hfp", "codec offer rejected", text("falling back to CVSD"));
            self.select_codec_state(AudioCodec::Cvsd);
            self.sco_pending = true;
            if let Some(handle) = self.handle {
                let _ = self.push_control(ControlAction::Setup {
                    handle,
                    params: self.sco_params(AudioCodec::Cvsd),
                });
            }
        }
    }

    fn stop_audio(&mut self) -> Result<(), Error> {
        self.ag_await = AgAwait::None;
        if let Some(handle) = self.sco_handle.take() {
            self.next_audio = None;
            self.sco_pending = false;
            self.push_control(ControlAction::Disconnect { handle })?;
            if let Some(acl) = self.handle {
                self.emit(HfpEvent::AudioDisconnected { handle: acl });
            }
        } else {
            self.sco_pending = false;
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
        if !self.config.accept_sco || self.sco_handle.is_some() {
            warn!(
                "hfp",
                "audio request rejected",
                bool("accept_sco", self.config.accept_sco),
                bool("active", self.sco_handle.is_some())
            );
            return self.push_control(ControlAction::Reject {
                handle,
                reason: Status::CONNECTION_REJECTED_LIMITED_RESOURCES,
            });
        }
        // An incoming eSCO link carries the codec selected during the `+BCS`
        // exchange; re-deriving it from the peer's advertised list would fall
        // back to CVSD after a successful mSBC negotiation.
        let codec = if link_type == ScoLinkType::Esco
            && self.codec_negotiation_supported()
            && self.selected_codec == AudioCodec::Msbc
        {
            AudioCodec::Msbc
        } else {
            AudioCodec::Cvsd
        };
        self.select_codec_state(codec);
        let mut params = self.sco_params(codec);
        params.link_type = link_type;
        self.sco_pending = true;
        self.push_control(ControlAction::Accept { handle, params })
    }

    fn on_sco_connected(
        &mut self,
        handle: ConnHandle,
        acl_handle: ConnHandle,
        addr: BdAddr,
        link_type: ScoLinkType,
    ) {
        if self.sco_handle.is_some() || self.handle != Some(acl_handle) {
            return;
        }
        if self.addr.is_some() && self.addr != Some(addr) {
            return;
        }
        if link_type == ScoLinkType::Sco && self.selected_codec == AudioCodec::Msbc {
            // An SCO link cannot carry mSBC. Fall back to narrowband speech.
            warn!("hfp", "codec fallback", text("SCO link cannot carry mSBC"));
            self.select_codec_state(AudioCodec::Cvsd);
        }
        self.sco_handle = Some(handle);
        self.sco_pending = false;
        self.sco_setup_fallback = false;
        self.ag_await = AgAwait::None;
        self.next_audio = Some(self.now);
        self.tx_underrun_reported = false;
        self.rx_underrun_reported = false;
        self.state = HfpState::Audio;
        let codec = self.selected_codec;
        info!(
            "hfp",
            "audio up",
            u16("handle", acl_handle.raw()),
            u8("codec", codec.id())
        );
        self.emit(HfpEvent::AudioConnected {
            handle: acl_handle,
            codec,
        });
    }

    fn on_sco_failed(&mut self, addr: BdAddr, status: Status) {
        if self.addr.is_some() && self.addr != Some(addr) {
            return;
        }
        if self.try_basic_setup_after_enhanced(status) {
            return;
        }
        self.sco_pending = false;
        self.ag_await = AgAwait::None;
        warn!("hfp", "audio setup failed", u8("status", status.raw()));
        self.emit(HfpEvent::Error(Error::Status(status)));
    }

    /// Retries the audio setup with the legacy command after a controller
    /// rejects the enhanced codec parameters.
    ///
    /// `Enhanced Setup Synchronous Connection` carries the codec explicitly but
    /// a controller may still reject its parameters with `Invalid HCI Command
    /// Parameters`. The legacy command reaches the same transparent eSCO link
    /// through the packet-type mask and the voice setting, so fall back to it
    /// once instead of failing the call. Also used when the controller only
    /// wires its SCO data path for one of the two commands.
    fn try_basic_setup_after_enhanced(&mut self, status: Status) -> bool {
        if self.sco_setup_fallback || status != Status::INVALID_HCI_COMMAND_PARAMETERS {
            return false;
        }
        let Some(handle) = self.handle else {
            return false;
        };
        let Some(esco) = self.sco_params(self.selected_codec).esco else {
            return false;
        };
        self.sco_setup_fallback = true;
        warn!(
            "hfp",
            "enhanced setup rejected",
            text("falling back to the legacy command")
        );
        match self.push_control(ControlAction::Setup {
            handle,
            params: ScoParams::transparent_basic(esco),
        }) {
            Ok(()) => {
                self.sco_pending = true;
                true
            }
            Err(_) => false,
        }
    }

    fn on_sco_disconnected(&mut self, handle: ConnHandle, _reason: Status) {
        if self.sco_handle != Some(handle) {
            return;
        }
        self.sco_handle = None;
        self.next_audio = None;
        self.sco_pending = false;
        self.ag_await = AgAwait::None;
        if self.state == HfpState::Audio {
            self.state = if self.slc_established {
                HfpState::Connected
            } else {
                HfpState::Idle
            };
        }
        if let Some(acl) = self.handle {
            info!("hfp", "audio down", u16("handle", acl.raw()));
            self.emit(HfpEvent::AudioDisconnected { handle: acl });
        }
    }

    fn on_sco_data(&mut self, handle: ConnHandle, packet_status: u8, data: &[u8]) {
        if self.sco_handle != Some(handle) || packet_status != 0 {
            return;
        }
        let mut dropped = 0;
        match self.selected_codec {
            AudioCodec::Cvsd => {
                for &byte in data {
                    if self.rx_pcm.push_back((byte as i8 as i16) << 8).is_err() {
                        dropped += 1;
                    }
                }
            }
            AudioCodec::Msbc => {
                let Self {
                    decoder,
                    rx_pcm_scratch,
                    rx_pcm,
                    ..
                } = self;
                let samples = match decoder.decode_packet(data, rx_pcm_scratch) {
                    Ok(frame) => frame.samples,
                    Err(_) => {
                        let _ = decoder.conceal(rx_pcm_scratch);
                        MSBC_PCM_SAMPLES
                    }
                };
                for &sample in &rx_pcm_scratch[..samples] {
                    if rx_pcm.push_back(sample).is_err() {
                        dropped += 1;
                    }
                }
            }
        }
        self.rx_underrun_reported = false;
        if dropped > 0 {
            warn!("hfp", "pcm rx overrun", dec("frames", dropped as u32));
            if let Some(acl) = self.handle {
                self.emit(HfpEvent::PcmOverrun {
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

    fn take_audio(&mut self) -> Option<HfpAction<'_>> {
        let handle = self.sco_handle?;
        let codec = self.selected_codec;
        let packet_samples = match codec {
            AudioCodec::Cvsd => usize::from(self.config.sco_packet_len)
                .min(SCO_PACKET)
                .max(1),
            AudioCodec::Msbc => MSBC_PCM_SAMPLES,
        };

        if self.tx_pcm.len() < packet_samples {
            self.note_audio_underrun();
            return None;
        }

        let len = match codec {
            AudioCodec::Cvsd => {
                let len = packet_samples.min(self.tx_pcm.len()).min(SCO_PACKET);
                self.tx_pcm.copy_prefix(&mut self.tx_pcm_scratch[..len]);
                self.tx_pcm.remove_prefix(len);
                for (out, &sample) in self.tx_scratch[..len]
                    .iter_mut()
                    .zip(&self.tx_pcm_scratch[..len])
                {
                    *out = (sample >> 8) as u8;
                }
                self.advance_audio(codec, len);
                len
            }
            AudioCodec::Msbc => {
                if SCO_PACKET < MSBC_PACKET_LEN {
                    return None;
                }
                self.tx_pcm
                    .copy_prefix(&mut self.tx_pcm_scratch[..MSBC_PCM_SAMPLES]);
                self.tx_pcm.remove_prefix(MSBC_PCM_SAMPLES);
                let Self {
                    encoder,
                    tx_pcm_scratch,
                    tx_scratch,
                    ..
                } = self;
                let result =
                    encoder.encode_packet(tx_pcm_scratch, &mut tx_scratch[..MSBC_PACKET_LEN]);
                let len = match result {
                    Ok(len) => len,
                    Err(_) => {
                        self.note_audio_underrun();
                        return None;
                    }
                };
                self.advance_audio(codec, MSBC_PCM_SAMPLES);
                len
            }
        };

        Some(HfpAction::SendSco {
            handle,
            data: &self.tx_scratch[..len],
        })
    }

    fn note_audio_underrun(&mut self) {
        let samples = match self.selected_codec {
            AudioCodec::Cvsd => usize::from(self.config.sco_packet_len)
                .min(SCO_PACKET)
                .max(1),
            AudioCodec::Msbc => MSBC_PCM_SAMPLES,
        };
        if !self.tx_underrun_reported {
            self.tx_underrun_reported = true;
            warn!("hfp", "pcm tx underrun", dec("frames", samples as u32));
            if let Some(handle) = self.handle {
                self.emit(HfpEvent::PcmUnderrun {
                    handle,
                    frames: samples,
                });
            }
        }
        self.advance_audio(self.selected_codec, samples);
    }

    fn advance_audio(&mut self, codec: AudioCodec, samples: usize) {
        let micros = (samples as u64).saturating_mul(1_000_000) / u64::from(codec.sample_rate());
        self.next_audio = Some(self.now.wrapping_add(Duration::from_micros(micros.max(1))));
    }

    // ---- Events --------------------------------------------------------

    fn emit(&mut self, event: HfpEvent) {
        if self.events.push_back(event).is_err() {
            self.events_dropped = self.events_dropped.saturating_add(1);
            warn!(
                "hfp",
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

#[derive(Clone, Copy, Debug)]
enum IndicatorField {
    Service,
    Signal,
    Battery,
    Roam,
}
