//! The A2DP source facade: SDP discovery, AVDTP setup, SBC encoding, and RTP
//! packetization.

use bt_core::{debug, info, warn};

use bt_classic_core::pcm::PcmRing;
use bt_classic_core::{
    CoreEventHandler, Event, HostOps, L2capAction, L2capEvent, LinkEvent, OwnerId, Psm, Registrar,
    Timeline, sdp::SdpProbe, sdp::SdpProbeOutcome,
};
use bt_classic_sbc::{Encoder, Preferences};
use bt_core::collections::Deque;
use bt_core::{BdAddr, ConnHandle, Duration, Error as CoreError, Instant, well_known};

use crate::START_RETRY;
use crate::avdtp::{self, MediaType, SepType, Session, SessionConfig, StreamState};
use crate::error::Error;
use crate::profile::{
    A2dpEvent, CodecConfig, Deferred, MAX_EVENTS, MAX_SBC_CAPABILITIES_LEN, MediaTx,
    encode_reconfigure_sbc_capabilities, encode_sbc_capabilities,
};
use crate::rtp;
use crate::sdp::RecordInfo;

/// Recommended capacity of the caller-provided source PCM ring, in samples.
///
/// The ring is bounded by the slice passed to the facade, so this is only a
/// suggested length.
pub const DEFAULT_PCM_SAMPLES: usize = 8192;

/// Maximum media packet size buffered by the default source.
pub const DEFAULT_MEDIA_LEN: usize = 672;

/// The source stream state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum SourceState {
    /// No link or stream is active.
    Idle,
    /// `connect` was requested and the ACL handle is not known yet.
    WaitingForLink,
    /// SDP discovery is in progress.
    Discovering,
    /// The AVDTP signaling channel is opening.
    Connecting,
    /// Stream setup is waiting for the application to satisfy the security policy.
    WaitingForSecurity,
    /// Remote stream endpoints are being discovered.
    FindingEndpoint,
    /// Codec capabilities are being exchanged.
    Negotiating,
    /// The stream is configured and waiting for Open.
    Configured,
    /// The stream establishment procedure or media channel is in progress.
    Opening,
    /// The stream is open and can be started.
    Open,
    /// Audio is streaming.
    Streaming,
    /// The stream is open but suspended.
    Suspended,
    /// The stream release procedure is in progress.
    Closing,
    /// The stream abort procedure is in progress.
    Aborting,
}

/// A deferred source signaling operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SourceAction {
    Discover,
    GetCapabilities {
        seid: u8,
        all: bool,
    },
    SetConfiguration {
        seid: u8,
        config: bt_classic_sbc::Config,
        delay_reporting: bool,
    },
    Open {
        seid: u8,
    },
    Start {
        seid: u8,
    },
    Suspend {
        seid: u8,
    },
    Reconfigure {
        seid: u8,
        config: bt_classic_sbc::Config,
    },
    Close {
        seid: u8,
    },
    Abort {
        seid: u8,
    },
    GetConfiguration {
        seid: u8,
    },
}

/// Source configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct SourceConfig {
    /// AVDTP session configuration, including security and media MTU.
    pub avdtp: SessionConfig,
    /// Local SBC capabilities advertised through AVDTP.
    pub local_capabilities: bt_classic_sbc::Capabilities,
    /// Codec preferences used to select the negotiated configuration.
    pub preferences: Preferences,
    /// RTP payload type.
    pub payload_type: u8,
    /// Whether to offer Delay Reporting in the local SEP capabilities.
    ///
    /// Delay Reporting is mandatory for a sink and optional for a source; when
    /// `false` this source neither advertises nor configures the capability.
    pub delay_reporting: bool,
    /// RTP synchronization source identifier.
    pub ssrc: u32,
    /// Initial RTP sequence number.
    pub initial_sequence: u16,
    /// Initial RTP timestamp.
    pub initial_timestamp: u32,
    /// SBC frames per RTP packet, `1..=15`. Zero selects a packet size from the
    /// MTU.
    pub frames_per_packet: u8,
    /// Maximum size of one RTP packet, including the header.
    ///
    /// This is an upper bound, not the advertised channel MTU. Packet sizing
    /// uses the smallest of this value, [`SessionConfig::media_mtu`], the peer
    /// receive MTU negotiated when the media channel opens, and the
    /// `MEDIA_LEN` buffer capacity. It must be at least 64 bytes and fit the
    /// negotiated SBC frame.
    pub max_media_packet: u16,
}

impl Default for SourceConfig {
    fn default() -> Self {
        Self {
            avdtp: SessionConfig::default(),
            local_capabilities: bt_classic_sbc::Capabilities::a2dp_mandatory(),
            preferences: Preferences::default(),
            payload_type: rtp::DEFAULT_PAYLOAD_TYPE,
            delay_reporting: true,
            ssrc: 0x1234_5678,
            initial_sequence: 0,
            initial_timestamp: 0,
            frames_per_packet: 0,
            max_media_packet: 672,
        }
    }
}

impl SourceConfig {
    /// Validates the configuration.
    pub fn validate(&self) -> Result<(), Error> {
        self.avdtp.validate()?;
        if self.payload_type > 0x7f
            || self.max_media_packet as usize <= rtp::HEADER_LEN
            || self.max_media_packet < 64
            || usize::from(self.frames_per_packet) > rtp::MAX_FRAMES
            || self.local_capabilities.validate().is_err()
        {
            return Err(Error::InvalidParameter);
        }
        Ok(())
    }
}

/// A sans-IO A2DP source.
///
/// The interleaved PCM ring borrows caller-provided storage through
/// [`PcmRing`], so the application can place it in a `static`, a `StaticCell`,
/// or DMA-capable memory. `MEDIA_LEN` is the size of the packet buffer returned
/// by [`poll_media`](Self::poll_media); it must be at least
/// [`SourceConfig::max_media_packet`].
pub struct A2dpSource<'a, const MEDIA_LEN: usize = DEFAULT_MEDIA_LEN> {
    config: SourceConfig,
    avdtp: Session,
    discovery: SdpProbe<RecordInfo>,
    local_seid: u8,
    remote_seid: Option<u8>,
    /// Remote endpoints already probed while looking for an SBC-capable sink.
    tried_seps: u64,
    encoder: Option<Encoder>,
    codec: Option<CodecConfig>,
    now: Instant,
    handle: Option<ConnHandle>,
    addr: Option<BdAddr>,
    connect_requested: bool,
    /// The source opened the AVDTP signaling channel and must drive discovery.
    initiated: bool,
    awaiting_security: bool,
    pending: Option<Deferred<SourceAction>>,
    awaiting_configuration: bool,
    remote_record: Option<RecordInfo>,
    state: SourceState,
    pcm: PcmRing<'a, i16>,
    scratch: [i16; bt_classic_sbc::MAX_PCM_SAMPLES],
    media: [u8; MEDIA_LEN],
    sequence: u16,
    timestamp: u32,
    next_packet: Option<Instant>,
    underrun_reported: bool,
    events: Deque<A2dpEvent, MAX_EVENTS>,
    events_dropped: u32,
}

impl<'a, const MEDIA_LEN: usize> A2dpSource<'a, MEDIA_LEN> {
    /// Creates a source that reads PCM from `pcm`.
    ///
    /// Returns [`Error::InvalidParameter`] when the configuration is invalid or
    /// when `MEDIA_LEN` cannot hold [`SourceConfig::max_media_packet`] bytes.
    pub fn new(config: SourceConfig, pcm: PcmRing<'a, i16>) -> Result<Self, Error> {
        config.validate()?;
        if MEDIA_LEN < usize::from(config.max_media_packet) {
            return Err(Error::InvalidParameter);
        }
        let avdtp = Session::new(config.avdtp)?;
        let mut source = Self {
            config,
            avdtp,
            discovery: crate::sdp::source_probe(),
            local_seid: 0,
            remote_seid: None,
            tried_seps: 0,
            encoder: None,
            codec: None,
            now: Instant::ZERO,
            handle: None,
            addr: None,
            connect_requested: false,
            initiated: false,
            awaiting_security: false,
            pending: None,
            awaiting_configuration: false,
            remote_record: None,
            state: SourceState::Idle,
            pcm,
            scratch: [0; bt_classic_sbc::MAX_PCM_SAMPLES],
            media: [0; MEDIA_LEN],
            sequence: config.initial_sequence,
            timestamp: config.initial_timestamp,
            next_packet: None,
            underrun_reported: false,
            events: Deque::new(),
            events_dropped: 0,
        };
        let mut capabilities = [0u8; MAX_SBC_CAPABILITIES_LEN];
        let len = encode_sbc_capabilities(
            &source.config.local_capabilities,
            source.config.delay_reporting,
            &mut capabilities,
        )?;
        source
            .avdtp
            .set_capability_validator(crate::profile::validate_a2dp_capabilities);
        source.local_seid = source
            .avdtp
            .add_audio_sep(SepType::Source, &capabilities[..len])?;
        Ok(source)
    }

    /// Returns the source configuration.
    #[must_use]
    pub const fn config(&self) -> SourceConfig {
        self.config
    }

    /// Registers the AVDTP PSM with the source's session policy.
    pub fn register_psms(
        &self,
        stack: &mut impl bt_classic_core::HostOps,
        owner: OwnerId,
    ) -> Result<(), CoreError> {
        stack.register_psm_for(Psm::AVDTP, owner, self.config.avdtp.psm_policy())
    }

    /// Returns the current source state.
    #[must_use]
    pub const fn state(&self) -> SourceState {
        self.state
    }

    /// Returns the negotiated codec, once configured.
    pub const fn codec(&self) -> Option<CodecConfig> {
        self.codec
    }

    /// Returns the media transport channel, once open.
    pub const fn media_cid(&self) -> Option<bt_classic_core::ChannelId> {
        self.avdtp.media_cid()
    }

    /// Returns the next RTP sequence number.
    #[must_use]
    pub const fn sequence(&self) -> u16 {
        self.sequence
    }

    /// Returns the next RTP timestamp.
    #[must_use]
    pub const fn timestamp(&self) -> u32 {
        self.timestamp
    }

    /// Returns the most recently reported sink delay, in tenths of a
    /// millisecond.
    #[must_use]
    pub const fn last_delay(&self) -> u16 {
        self.avdtp.last_delay()
    }

    /// Returns the most recently discovered remote A2DP service record.
    #[must_use]
    pub const fn remote_record(&self) -> Option<RecordInfo> {
        self.remote_record
    }

    /// Returns the AVDTP session for advanced use.
    #[must_use]
    pub const fn session(&self) -> &Session {
        &self.avdtp
    }

    /// Connects to `addr`.
    ///
    /// The source starts SDP discovery as soon as the ACL connection handle for
    /// `addr` is known (through [`bt_classic_core::Event::Connected`]) and then
    /// follows the AVDTP stream setup sequence automatically. A tracked ACL
    /// handle for a different peer is never used for this request.
    pub fn connect(&mut self, now: Instant, addr: BdAddr) -> Result<(), Error> {
        if !matches!(self.state, SourceState::Idle) {
            return Err(Error::UnexpectedState);
        }
        self.now = now;
        match self.handle {
            Some(handle) if self.addr == Some(addr) => {
                self.addr = Some(addr);
                self.connect_requested = false;
                self.begin_discovery(handle)
            }
            Some(_) => {
                // The tracked ACL belongs to a different peer; wait for the
                // requested peer's connected event instead of using it.
                let _ = self.avdtp.disconnect();
                self.handle = None;
                self.addr = Some(addr);
                self.connect_requested = true;
                self.state = SourceState::WaitingForLink;
                Ok(())
            }
            None => {
                self.addr = Some(addr);
                self.connect_requested = true;
                self.state = SourceState::WaitingForLink;
                Ok(())
            }
        }
    }

    /// Skips SDP discovery and connects to an already-known ACL `handle`.
    pub fn connect_direct(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        addr: BdAddr,
    ) -> Result<(), Error> {
        if !matches!(self.state, SourceState::Idle) {
            return Err(Error::UnexpectedState);
        }
        if let Some(current) = self.handle
            && (current != handle || self.addr.is_some_and(|current| current != addr))
        {
            return Err(Error::InvalidParameter);
        }
        self.now = now;
        self.handle = Some(handle);
        self.addr = Some(addr);
        self.connect_requested = false;
        self.begin_signaling(handle)
    }

    /// Suspends an active stream.
    ///
    /// A busy signaling channel defers the command and retries it within the
    /// session response timeout; `next_deadline` wakes the runner for it.
    pub fn suspend(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if self.state != SourceState::Streaming {
            return Err(Error::UnexpectedState);
        }
        let seid = self.remote_seid.ok_or(Error::UnexpectedState)?;
        self.schedule_action(SourceAction::Suspend { seid })
    }

    /// Starts an open stream.
    ///
    /// This works for a stream opened by either role, including a peer-initiated
    /// source-as-ACP session, and for resuming a suspended stream.
    pub fn start(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if !matches!(self.state, SourceState::Open | SourceState::Suspended) {
            return Err(Error::UnexpectedState);
        }
        let seid = self.remote_seid.ok_or(Error::UnexpectedState)?;
        self.schedule_action(SourceAction::Start { seid })
    }

    /// Resumes a suspended stream.
    pub fn resume(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if self.state != SourceState::Suspended {
            return Err(Error::UnexpectedState);
        }
        let seid = self.remote_seid.ok_or(Error::UnexpectedState)?;
        self.schedule_action(SourceAction::Start { seid })
    }

    /// Closes the stream.
    ///
    /// An active stream stays in [`SourceState::Closing`] until the peer
    /// confirms the release; later setup is rejected until then. Calling
    /// `close` while setup is in progress cancels discovery and signaling work.
    pub fn close(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if self.state == SourceState::Closing {
            return Ok(());
        }
        let seid = self
            .remote_seid
            .or_else(|| self.avdtp.stream().map(|stream| stream.remote_seid));
        let stream_state = self.avdtp.stream().map(|stream| stream.state);
        if let Some(seid) = seid
            && stream_state.is_some_and(|state| {
                matches!(
                    state,
                    StreamState::Configured | StreamState::Open | StreamState::Streaming
                )
            })
        {
            let previous = self.state;
            self.state = SourceState::Closing;
            self.next_packet = None;
            if let Err(error) = self.schedule_action(SourceAction::Close { seid }) {
                self.state = previous;
                return Err(error);
            }
            return Ok(());
        }
        // No closable stream: cancel any setup in progress so a later SDP
        // result or link event cannot resume it.
        if let Some(handle) = self.handle {
            self.discovery.abort(handle);
        }
        let _ = self.avdtp.disconnect();
        self.stop_stream();
        self.connect_requested = false;
        self.awaiting_security = false;
        self.initiated = false;
        self.state = SourceState::Idle;
        Ok(())
    }

    /// Aborts the active stream, resetting both endpoints to idle.
    pub fn abort(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        let seid = self
            .remote_seid
            .or_else(|| self.avdtp.stream().map(|stream| stream.remote_seid))
            .ok_or(Error::UnexpectedState)?;
        let previous = self.state;
        self.next_packet = None;
        self.state = SourceState::Aborting;
        if let Err(error) = self.schedule_action(SourceAction::Abort { seid }) {
            self.state = previous;
            return Err(error);
        }
        Ok(())
    }

    /// Reconfigures the open stream with `config`.
    ///
    /// The stream must be open (suspended or not yet started); the negotiated
    /// codec is updated when the peer accepts the Reconfigure command.
    pub fn reconfigure(
        &mut self,
        now: Instant,
        config: bt_classic_sbc::Config,
    ) -> Result<(), Error> {
        self.now = now;
        let stream = self.avdtp.stream().ok_or(Error::UnexpectedState)?;
        if stream.state != StreamState::Open {
            return Err(Error::UnexpectedState);
        }
        let seid = stream.remote_seid;
        self.schedule_action(SourceAction::Reconfigure { seid, config })
    }

    /// Requests the peer's current stream configuration.
    ///
    /// The result is delivered as [`A2dpEvent::ConfigurationReceived`].
    pub fn get_configuration(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        let stream = self.avdtp.stream().ok_or(Error::UnexpectedState)?;
        let seid = stream.remote_seid;
        self.schedule_action(SourceAction::GetConfiguration { seid })
    }

    /// Disconnects the stream and signaling channel.
    pub fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if let Some(handle) = self.handle {
            self.discovery.abort(handle);
        }
        let result = self.avdtp.disconnect();
        self.clear_connection_state();
        result
    }

    /// Copies interleaved `i16` samples into the PCM ring.
    ///
    /// Returns the number of samples accepted. The remainder is dropped and
    /// reported as [`A2dpEvent::PcmOverrun`].
    pub fn write_pcm(&mut self, samples: &[i16]) -> Result<usize, Error> {
        let written = self.pcm.push_slice(samples);
        if written < samples.len() {
            let channels = self.codec.map(|codec| codec.channels()).unwrap_or(2).max(1);
            let frames = (samples.len() - written) / channels;
            if frames > 0
                && let Some(handle) = self.handle
            {
                self.emit(A2dpEvent::PcmOverrun { handle, frames });
            }
        }
        Ok(written)
    }

    /// Returns the number of complete SBC frames currently buffered.
    #[must_use]
    pub fn buffered_frames(&self) -> usize {
        match self.codec {
            Some(codec) => self.pcm.len() / codec.pcm_samples().max(1),
            None => 0,
        }
    }

    /// Returns one RTP packet when the pacing deadline has been reached.
    ///
    /// The returned packet borrows the internal media buffer. The caller
    /// applies it with `Host::l2cap_send`. If the L2CAP channel cannot accept
    /// the SDU, the packet is lost; callers should poll actions and events
    /// before asking for media.
    pub fn poll_media(&mut self) -> Option<MediaTx<'_>> {
        let cid = self.avdtp.media_cid()?;
        if self.state != SourceState::Streaming {
            return None;
        }
        let deadline = self.next_packet?;
        if !Instant::reached(self.now, deadline) {
            return None;
        }
        let codec = self.codec?;
        let frame_samples = codec.pcm_samples();
        let samples_per_frame = codec.sbc.pcm_frames() as u32;
        let frame_len = codec.sbc.frame_len();
        let sample_rate = codec.sample_rate();
        let available = self.pcm.len() / frame_samples;
        let max_packet = self.media_packet_budget(self.avdtp.media_peer_mtu());
        let payload = max_packet.saturating_sub(rtp::HEADER_LEN + 1);
        let max_frames = payload / frame_len;
        if max_frames == 0 {
            self.fail(Error::NoResources);
            return None;
        }
        let configured = if self.config.frames_per_packet == 0 {
            max_frames.min(8)
        } else {
            usize::from(self.config.frames_per_packet).min(max_frames)
        }
        .clamp(1, rtp::MAX_FRAMES);
        let frames = available.min(configured);

        if frames == 0 {
            if !self.underrun_reported {
                self.underrun_reported = true;
                if let Some(handle) = self.handle {
                    self.emit(A2dpEvent::PcmUnderrun {
                        handle,
                        frames: configured.saturating_mul(codec.sbc.pcm_frames()),
                    });
                }
            }
            self.next_packet = Some(self.advance_deadline(1, samples_per_frame, sample_rate));
            return None;
        }

        self.underrun_reported = false;
        let header = rtp::Header {
            marker: false,
            payload_type: self.config.payload_type,
            sequence: self.sequence,
            timestamp: self.timestamp,
            ssrc: self.config.ssrc,
        };
        let mut offset = header.encode(&mut self.media[..]).ok()?;
        match rtp::write_media_header(&mut self.media[offset..], frames as u8) {
            Ok(len) => offset += len,
            Err(error) => {
                self.fail(Error::Rtp(error));
                return None;
            }
        }

        let mut encode_error = None;
        {
            let encoder = self.encoder.as_mut()?;
            for _ in 0..frames {
                self.pcm.copy_out(&mut self.scratch[..frame_samples], 0);
                let end = offset + frame_len;
                if end > self.media.len() {
                    encode_error = Some(Error::NoResources);
                    break;
                }
                match encoder.encode(&self.scratch[..frame_samples], &mut self.media[offset..end]) {
                    Ok(len) => offset += len,
                    Err(error) => {
                        encode_error = Some(Error::Sbc(error));
                        break;
                    }
                }
            }
        }
        if let Some(error) = encode_error {
            self.fail(error);
            return None;
        }

        self.sequence = self.sequence.wrapping_add(1);
        self.timestamp = self
            .timestamp
            .wrapping_add(samples_per_frame * frames as u32);
        self.next_packet = Some(self.advance_deadline(frames, samples_per_frame, sample_rate));

        Some(MediaTx {
            cid,
            data: &self.media[..offset],
            frames: frames as u8,
        })
    }

    /// Returns the next profile deadline.
    pub fn next_deadline(&self) -> Option<Instant> {
        let mut deadline = self.avdtp.next_deadline();
        if let Some(pending) = self.pending {
            deadline = Some(earlier(deadline, pending.retry_at));
        }
        if self.state == SourceState::Streaming
            && let Some(media) = self.next_packet
        {
            deadline = Some(earlier(deadline, media));
        }
        deadline
    }

    /// Expires timers and retries deferred operations.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.now = now;
        self.avdtp.handle_timeout(now);
        self.drain_avdtp();
        self.run_pending(false);
    }

    /// Returns the next queued action.
    pub fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        if let Some(action) = self.discovery.pop_action() {
            return Some(action);
        }
        self.avdtp.poll_action()
    }

    /// Returns the next application event.
    pub fn poll_event(&mut self) -> Option<A2dpEvent> {
        self.events.pop_front()
    }

    /// Returns the number of events dropped because the queue was full.
    #[must_use]
    pub const fn events_dropped(&self) -> u32 {
        self.events_dropped
    }

    /// Consumes one core event.
    pub fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error> {
        self.now = now;
        if let Some(link) = event.link() {
            match link {
                LinkEvent::Connected { handle, addr } => {
                    if let Some(current) = self.handle
                        && current != handle
                    {
                        return Ok(());
                    }
                    if self.connect_requested && self.addr != Some(addr) {
                        // A different peer connected while a connect(addr) is
                        // pending; do not start setup against it.
                        return Ok(());
                    }
                    self.handle = Some(handle);
                    self.addr = Some(addr);
                    self.emit(A2dpEvent::Connected { handle, addr });
                    if self.connect_requested {
                        self.connect_requested = false;
                        self.begin_discovery(handle)?;
                    }
                    return Ok(());
                }
                LinkEvent::Disconnected { handle, reason } => {
                    if self.handle == Some(handle) || self.handle.is_none() {
                        let _ = self.avdtp.handle_core_event(now, event);
                        self.drain_avdtp();
                        self.reset_link();
                        self.emit(A2dpEvent::Disconnected { handle, reason });
                    }
                    return Ok(());
                }
                LinkEvent::SecurityState { handle, state } => {
                    if self.handle != Some(handle) {
                        return Ok(());
                    }
                    let _ = self.avdtp.handle_core_event(now, event);
                    self.drain_avdtp();
                    if self.awaiting_security && self.config.avdtp.security.is_satisfied_by(state) {
                        self.awaiting_security = false;
                        if let Some(handle) = self.handle {
                            self.begin_signaling(handle)?;
                        }
                    }
                    return Ok(());
                }
                LinkEvent::SecurityRequired {
                    handle,
                    requirements,
                } => {
                    if self.handle.is_none() || self.handle == Some(handle) {
                        self.emit(A2dpEvent::SecurityRequired {
                            handle,
                            requirements,
                        });
                    }
                    return Ok(());
                }
            }
        }

        if let Some(l2cap) = event.l2cap() {
            let adopted = match l2cap {
                L2capEvent::Request { handle, psm, .. }
                | L2capEvent::Opened { handle, psm, .. }
                    if psm == avdtp::AVDTP_PSM =>
                {
                    Some(handle)
                }
                _ => None,
            };
            if let Some(handle) = adopted
                && self.handle.is_none()
                && !self.connect_requested
            {
                self.handle = Some(handle);
            }
        }

        if self.is_sdp_input(event) {
            match self.discovery.handle_event(event) {
                Ok(SdpProbeOutcome::Complete { info, .. }) => {
                    self.remote_record = Some(info);
                    if let Some(handle) = self.handle {
                        let _ = self.begin_signaling(handle);
                    }
                }
                Ok(SdpProbeOutcome::Record { .. } | SdpProbeOutcome::Ignored) => {}
                Err(error) => self.handle_discovery_error(error.into()),
            }
            return Ok(());
        }

        let result = self.avdtp.handle_core_event(now, event);
        self.drain_avdtp();
        result?;
        Ok(())
    }

    fn is_sdp_input(&self, event: &Event<'_>) -> bool {
        if let Some(l2cap) = event.l2cap() {
            return match l2cap {
                L2capEvent::Opened { psm, .. } if psm == bt_classic_core::sdp::SDP_PSM => true,
                L2capEvent::Closed { psm, direction, .. } => {
                    psm == bt_classic_core::sdp::SDP_PSM
                        && direction == bt_classic_core::ChannelDirection::Outbound
                }
                _ => false,
            };
        }
        event.sdp().is_some()
    }

    fn begin_discovery(&mut self, handle: ConnHandle) -> Result<(), Error> {
        if self.discovery.is_active() {
            return Ok(());
        }
        match self.discovery.start(handle) {
            Ok(()) => {
                self.state = SourceState::Discovering;
                Ok(())
            }
            Err(error) => {
                self.fail(error.into());
                Ok(())
            }
        }
    }

    fn handle_discovery_error(&mut self, error: Error) {
        self.connect_requested = false;
        if self.state == SourceState::Discovering {
            self.state = SourceState::Idle;
        }
        self.fail(error);
    }

    fn begin_signaling(&mut self, handle: ConnHandle) -> Result<(), Error> {
        if self.avdtp.signaling_cid().is_some() {
            // The signaling channel is still open from a released stream. The
            // original initiator keeps that role; drive discovery again instead
            // of waiting for a SignalingConnected event that will not arrive.
            if self.initiated {
                self.drive_endpoint_discovery();
            } else {
                self.state = SourceState::Connecting;
            }
            return Ok(());
        }
        match self.avdtp.connect_signaling(self.now, handle) {
            Ok(initiated) => {
                // A sink that opened the signaling channel itself is the
                // initiator and expects this source to answer its commands.
                self.initiated = initiated;
                self.state = SourceState::Connecting;
                Ok(())
            }
            Err(Error::InsufficientSecurity) => {
                self.awaiting_security = true;
                self.state = SourceState::WaitingForSecurity;
                self.drain_avdtp();
                Ok(())
            }
            Err(error) => {
                self.fail(error);
                Err(error)
            }
        }
    }

    fn drive_endpoint_discovery(&mut self) {
        self.state = SourceState::FindingEndpoint;
        self.dispatch_action(SourceAction::Discover);
    }

    fn drain_avdtp(&mut self) {
        while let Some(event) = self.avdtp.poll_event() {
            self.handle_avdtp_event(event);
        }
    }

    fn handle_avdtp_event(&mut self, event: avdtp::Event) {
        match event {
            avdtp::Event::SignalingConnected { .. } => {
                // Only the side that opened the signaling channel starts
                // discovery. A source that accepted an inbound channel waits
                // for the remote initiator (for example a sink using
                // `A2dpSink::connect`) to drive the stream setup.
                if self.initiated {
                    info!("a2dp", "signaling connected", text("driving discovery"));
                    self.drive_endpoint_discovery();
                } else {
                    info!(
                        "a2dp",
                        "signaling connected",
                        text("peer initiated, waiting for its setup")
                    );
                }
            }
            avdtp::Event::DiscoveryComplete { .. } => {
                self.tried_seps = 0;
                if let Err(error) = self.try_next_sink_sep() {
                    self.fail(error);
                }
            }
            avdtp::Event::CapabilitiesReceived { seid } => {
                if self.awaiting_configuration {
                    self.awaiting_configuration = false;
                    if self.remote_seid == Some(seid)
                        && let Some(handle) = self.handle
                        && let Ok(codec) = self.peer_configuration(seid)
                    {
                        self.emit(A2dpEvent::ConfigurationReceived { handle, codec });
                    }
                    return;
                }
                if self.remote_seid != Some(seid) {
                    return;
                }
                let has_sbc = self
                    .avdtp
                    .remote_sep(seid)
                    .map(|sep| crate::sdp::sbc_capability(sep.capabilities()).is_ok())
                    .unwrap_or(false);
                if has_sbc {
                    self.negotiate(seid);
                } else {
                    debug!(
                        "a2dp",
                        "endpoint skipped",
                        u8("seid", seid),
                        text("no SBC capability")
                    );
                    if let Err(error) = self.try_next_sink_sep() {
                        self.fail(error);
                    }
                }
            }
            avdtp::Event::Configured { remote_seid, .. } => {
                // This event also arrives after a Reconfigure on an already
                // open stream, so always rebuild the codec and preserve the
                // facade state in that case.
                self.remote_seid = Some(remote_seid);
                if let Err(error) = self.adopt_configuration() {
                    self.fail(error);
                    return;
                }
                let Some(codec) = self.codec else {
                    self.fail(Error::UnexpectedState);
                    return;
                };
                if let Some(handle) = self.handle {
                    self.emit(A2dpEvent::Configured { handle, codec });
                }
                let Some(stream) = self.avdtp.stream() else {
                    self.fail(Error::UnexpectedState);
                    return;
                };
                let stream_state = stream.state;
                let initiator = stream.initiator;
                match stream_state {
                    StreamState::Configured => {
                        if initiator && let Some(seid) = self.remote_seid {
                            self.state = SourceState::Opening;
                            self.dispatch_action(SourceAction::Open { seid });
                        } else {
                            self.state = SourceState::Configured;
                        }
                    }
                    StreamState::Open => {
                        // Reconfigure leaves the stream OPEN: keep the current
                        // facade state and do not issue Open.
                        if !matches!(
                            self.state,
                            SourceState::Open | SourceState::Suspended | SourceState::Streaming
                        ) {
                            self.state = SourceState::Open;
                        }
                    }
                    _ => {}
                }
            }
            avdtp::Event::Opened { remote_seid, .. } => {
                self.remote_seid = Some(remote_seid);
                let initiator = self
                    .avdtp
                    .stream()
                    .map(|stream| stream.initiator)
                    .unwrap_or(false);
                if initiator {
                    self.state = SourceState::Opening;
                    self.request_start();
                } else {
                    self.state = SourceState::Open;
                    self.run_pending(true);
                }
            }
            avdtp::Event::MediaConnected { .. } => {
                if self.state == SourceState::Opening {
                    self.state = SourceState::Open;
                }
                let initiator = self
                    .avdtp
                    .stream()
                    .map(|stream| stream.initiator)
                    .unwrap_or(false);
                if initiator {
                    self.request_start();
                }
                self.run_pending(true);
            }
            avdtp::Event::Started { .. } => {
                // The peer was faster than a Start still waiting to be sent.
                self.pending
                    .take_if(|pending| matches!(pending.action, SourceAction::Start { .. }));
                self.state = SourceState::Streaming;
                self.next_packet = Some(self.now);
                self.underrun_reported = false;
                info!("a2dp", "source streaming", |line| {
                    if let Some(handle) = self.handle {
                        line.u16("handle", handle.raw());
                    }
                });
                if let Some(handle) = self.handle {
                    self.emit(A2dpEvent::Streaming { handle });
                }
            }
            avdtp::Event::Suspended { .. } => {
                // The peer was faster than a Suspend still waiting to be sent.
                self.pending
                    .take_if(|pending| matches!(pending.action, SourceAction::Suspend { .. }));
                self.state = SourceState::Suspended;
                self.next_packet = None;
                info!("a2dp", "source suspended");
                if let Some(handle) = self.handle {
                    self.emit(A2dpEvent::Suspended { handle });
                }
            }
            avdtp::Event::DelayReported { delay } => {
                if let Some(handle) = self.handle {
                    self.emit(A2dpEvent::DelayReported { handle, delay });
                }
            }
            avdtp::Event::Closed { .. } => {
                info!("a2dp", "source stream closed");
                let active = self.codec.is_some() || self.remote_seid.is_some();
                self.stop_stream();
                self.pending = None;
                self.state = SourceState::Idle;
                if active && let Some(handle) = self.handle {
                    self.emit(A2dpEvent::Closed { handle });
                }
            }
            avdtp::Event::Aborted { .. } => {
                info!("a2dp", "source stream aborted");
                let active = self.codec.is_some();
                self.stop_stream();
                self.pending = None;
                self.state = SourceState::Idle;
                if active && let Some(handle) = self.handle {
                    self.emit(A2dpEvent::Aborted { handle });
                }
            }
            avdtp::Event::MediaClosed { reason, .. } => {
                if matches!(self.state, SourceState::Closing | SourceState::Aborting) {
                    return;
                }
                info!("a2dp", "source media closed");
                let active = self.codec.is_some()
                    || self.remote_seid.is_some()
                    || self.state == SourceState::Opening
                    || self.state == SourceState::Open;
                self.stop_stream();
                self.pending = None;
                self.state = SourceState::Idle;
                if active && let Some(handle) = self.handle {
                    self.emit(A2dpEvent::MediaClosed { handle, reason });
                }
            }
            avdtp::Event::SignalingClosed { handle, reason } => {
                info!("a2dp", "signaling closed");
                self.stop_stream();
                self.pending = None;
                self.awaiting_configuration = false;
                self.connect_requested = false;
                self.awaiting_security = false;
                self.initiated = false;
                self.state = SourceState::Idle;
                self.emit(A2dpEvent::SignalingClosed { handle, reason });
            }
            avdtp::Event::SecurityRequired {
                handle,
                requirements,
            } => self.emit(A2dpEvent::SecurityRequired {
                handle,
                requirements,
            }),
            avdtp::Event::Rejected {
                signal: avdtp::SignalId::GetAllCapabilities,
                error: _,
                detail: _,
            } => {
                let Some(seid) = self.remote_seid else {
                    self.fail(Error::UnexpectedState);
                    return;
                };
                self.dispatch_action(SourceAction::GetCapabilities { seid, all: false });
            }
            avdtp::Event::Rejected {
                signal: avdtp::SignalId::GetCapabilities | avdtp::SignalId::SetConfiguration,
                error,
                detail: _,
            } => {
                if self.try_next_sink_sep().is_err() {
                    self.fail(Error::Rejected(error));
                }
            }
            avdtp::Event::Rejected {
                signal: avdtp::SignalId::Suspend,
                error,
                detail: _,
            } => {
                // Suspend falls back to its initial STREAMING state.
                self.pending = None;
                self.emit(A2dpEvent::Error(Error::Rejected(error)));
            }
            avdtp::Event::Rejected {
                signal: avdtp::SignalId::Reconfigure | avdtp::SignalId::GetConfiguration,
                error,
                detail: _,
            } => {
                self.pending = None;
                self.awaiting_configuration = false;
                self.emit(A2dpEvent::Error(Error::Rejected(error)));
            }
            avdtp::Event::Rejected {
                signal: _,
                error,
                detail: _,
            } => {
                self.fail(Error::Rejected(error));
            }
            avdtp::Event::Timeout { signal } => match signal {
                avdtp::SignalId::Suspend
                | avdtp::SignalId::Reconfigure
                | avdtp::SignalId::GetConfiguration => {
                    self.pending = None;
                    self.awaiting_configuration = false;
                    self.emit(A2dpEvent::Error(Error::Timeout));
                }
                _ => self.fail(Error::Timeout),
            },
            avdtp::Event::ProtocolError { error } => self.fail(Error::Malformed(error)),
            avdtp::Event::Disconnected { .. } => {
                // The facade emits `Disconnected` once from the ACL link event;
                // the session has already reset its own state.
                self.reset_link();
            }
            _ => {}
        }
    }

    /// Returns the peer's last configuration as a resolved SBC configuration.
    fn peer_configuration(&self, seid: u8) -> Result<CodecConfig, Error> {
        let remote = self.avdtp.remote_sep(seid).ok_or(Error::NotFound)?;
        let config = crate::profile::resolve_sbc_configuration(
            &self.config.local_capabilities,
            remote.capabilities(),
            self.config.preferences.bitpool,
        )?;
        Ok(CodecConfig::sbc(config))
    }

    /// Probes the next untried remote sink endpoint.
    ///
    /// A peer may expose several sink endpoints of the same media type, and only
    /// some of them may advertise SBC. Walk the candidates until one carries an
    /// SBC media codec rather than failing on the first incompatible endpoint.
    fn try_next_sink_sep(&mut self) -> Result<(), Error> {
        let Some(seid) = self
            .avdtp
            .remote_seps()
            .iter()
            .find(|sep| {
                sep.tsep == SepType::Sink
                    && sep.media_type == MediaType::Audio
                    && !sep.in_use
                    && !self.sep_tried(sep.seid)
            })
            .map(|sep| sep.seid)
        else {
            return Err(Error::NotFound);
        };
        self.tried_seps |= 1u64 << seid;
        self.remote_seid = Some(seid);
        self.state = SourceState::Negotiating;
        // GetCapabilities omits non-basic categories such as Delay Reporting.
        // Ask for the complete list; older peers that reject GetAllCapabilities
        // fall back to GetCapabilities below.
        self.dispatch_action(SourceAction::GetCapabilities { seid, all: true });
        Ok(())
    }

    const fn sep_tried(&self, seid: u8) -> bool {
        self.tried_seps & (1u64 << seid) != 0
    }

    fn negotiate(&mut self, seid: u8) {
        let result = (|| -> Result<(bt_classic_sbc::Config, bool), Error> {
            let remote = self.avdtp.remote_sep(seid).ok_or(Error::NotFound)?;
            let capability = crate::sdp::sbc_capability(remote.capabilities())?;
            let remote_capabilities = bt_classic_sbc::Capabilities::decode(capability)?;
            let common = self
                .config
                .local_capabilities
                .intersect(&remote_capabilities)?;
            let config = common.select(&self.config.preferences)?;
            let delay_reporting = self.config.delay_reporting
                && remote.contains_category(crate::avdtp::signal::category::DELAY_REPORTING);
            self.check_frame_budget(config.frame_len(), None)?;
            Ok((config, delay_reporting))
        })();
        match result {
            Ok((config, delay_reporting)) => {
                self.dispatch_action(SourceAction::SetConfiguration {
                    seid,
                    config,
                    delay_reporting,
                });
            }
            Err(error) => self.fail(error),
        }
    }

    fn adopt_configuration(&mut self) -> Result<(), Error> {
        let stream = self.avdtp.stream().ok_or(Error::UnexpectedState)?;
        let config = crate::profile::resolve_sbc_configuration(
            &self.config.local_capabilities,
            stream.capabilities,
            self.config.preferences.bitpool,
        )?;
        self.check_frame_budget(config.frame_len(), self.avdtp.media_peer_mtu())?;
        self.encoder = Some(Encoder::new(config)?);
        self.codec = Some(CodecConfig::sbc(config));
        Ok(())
    }

    /// Returns the largest RTP packet this source may emit.
    ///
    /// The size is bounded by the configured packet limit, the local media
    /// receive MTU, the peer receive MTU negotiated for the media channel (or
    /// the local media MTU before it opens), and the `MEDIA_LEN` buffer.
    fn media_packet_budget(&self, peer_mtu: Option<u16>) -> usize {
        let peer_mtu = peer_mtu.map_or(usize::from(self.config.avdtp.media_mtu), usize::from);
        (self.config.max_media_packet as usize)
            .min(usize::from(self.config.avdtp.media_mtu))
            .min(peer_mtu)
            .min(MEDIA_LEN)
    }

    /// Checks that one complete SBC frame fits the media packet budget.
    ///
    /// This source does not fragment SBC frames, so a frame must fit both the
    /// local budget and the A2DP minimum L2CAP MTU that a conformant peer may
    /// negotiate.
    fn check_frame_budget(&self, frame_len: usize, peer_mtu: Option<u16>) -> Result<(), Error> {
        let required = rtp::HEADER_LEN + 1 + frame_len;
        let budget = self
            .media_packet_budget(peer_mtu)
            .min(usize::from(avdtp::MIN_L2CAP_MTU));
        if required > budget {
            return Err(Error::NoResources);
        }
        Ok(())
    }

    /// Requests an automatic Start for the initiator role.
    fn request_start(&mut self) {
        if matches!(
            self.state,
            SourceState::Streaming
                | SourceState::Suspended
                | SourceState::Closing
                | SourceState::Aborting
        ) {
            return;
        }
        if matches!(
            self.pending,
            Some(Deferred {
                action: SourceAction::Start { .. },
                ..
            })
        ) {
            return;
        }
        let Some(seid) = self.remote_seid else {
            return;
        };
        if self
            .avdtp
            .stream()
            .is_none_or(|stream| stream.state != StreamState::Open)
        {
            return;
        }
        self.dispatch_action(SourceAction::Start { seid });
    }

    /// Attempts `action` immediately, deferring it when the session is busy.
    fn schedule_action(&mut self, action: SourceAction) -> Result<(), Error> {
        let deadline = self.now.wrapping_add(self.config.avdtp.response_timeout);
        match self.execute_action(action) {
            Ok(()) => {
                self.pending = None;
                Ok(())
            }
            Err(error) if error.is_would_block() => {
                self.pending = Some(Deferred {
                    action,
                    retry_at: self.now.wrapping_add(START_RETRY),
                    deadline,
                });
                Ok(())
            }
            Err(error) => {
                self.pending = None;
                Err(error)
            }
        }
    }

    fn dispatch_action(&mut self, action: SourceAction) {
        if let Err(error) = self.schedule_action(action) {
            self.fail(error);
        }
    }

    fn execute_action(&mut self, action: SourceAction) -> Result<(), Error> {
        match action {
            SourceAction::Discover => self.avdtp.discover(self.now),
            SourceAction::GetCapabilities { seid, all } => {
                if all {
                    self.avdtp.get_all_capabilities(self.now, seid)
                } else {
                    self.avdtp.get_capabilities(self.now, seid)
                }
            }
            SourceAction::SetConfiguration {
                seid,
                config,
                delay_reporting,
            } => {
                let mut capabilities = [0u8; MAX_SBC_CAPABILITIES_LEN];
                let len = encode_sbc_capabilities(
                    &bt_classic_sbc::Capabilities::from_config(config),
                    delay_reporting,
                    &mut capabilities,
                )?;
                self.avdtp.set_configuration(
                    self.now,
                    seid,
                    self.local_seid,
                    &capabilities[..len],
                )?;
                self.state = SourceState::Negotiating;
                Ok(())
            }
            SourceAction::Open { seid } => {
                self.avdtp.open(self.now, seid)?;
                self.state = SourceState::Opening;
                Ok(())
            }
            SourceAction::Start { seid } => {
                if self.avdtp.media_cid().is_none() {
                    return Err(Error::WouldBlock);
                }
                self.avdtp.start(self.now, seid)
            }
            SourceAction::Suspend { seid } => self.avdtp.suspend(self.now, seid),
            SourceAction::Reconfigure { seid, config } => {
                let mut capabilities = [0u8; MAX_SBC_CAPABILITIES_LEN];
                let len = encode_reconfigure_sbc_capabilities(
                    &bt_classic_sbc::Capabilities::from_config(config),
                    &mut capabilities,
                )?;
                self.avdtp.reconfigure(self.now, seid, &capabilities[..len])
            }
            SourceAction::Close { seid } => {
                self.avdtp.close(self.now, seid)?;
                self.state = SourceState::Closing;
                self.next_packet = None;
                Ok(())
            }
            SourceAction::Abort { seid } => {
                self.avdtp.abort(self.now, seid)?;
                self.state = SourceState::Aborting;
                self.next_packet = None;
                Ok(())
            }
            SourceAction::GetConfiguration { seid } => {
                self.avdtp.get_configuration(self.now, seid)?;
                self.awaiting_configuration = true;
                Ok(())
            }
        }
    }

    fn run_pending(&mut self, force: bool) {
        let Some(mut pending) = self.pending else {
            return;
        };
        if !force && !Instant::reached(self.now, pending.retry_at) {
            return;
        }
        if Instant::reached(self.now, pending.deadline) {
            self.pending = None;
            self.pending_timeout(pending.action);
            return;
        }
        match self.execute_action(pending.action) {
            Ok(()) => self.pending = None,
            Err(error) if error.is_would_block() => {
                pending.retry_at = self.now.wrapping_add(START_RETRY);
                self.pending = Some(pending);
            }
            Err(error) => {
                self.pending = None;
                self.fail(error);
            }
        }
    }

    fn pending_timeout(&mut self, action: SourceAction) {
        match action {
            SourceAction::Suspend { .. }
            | SourceAction::Reconfigure { .. }
            | SourceAction::GetConfiguration { .. } => {
                self.awaiting_configuration = false;
                self.emit(A2dpEvent::Error(Error::Timeout));
            }
            _ => self.fail(Error::Timeout),
        }
    }

    fn stop_stream(&mut self) {
        self.pending = None;
        self.encoder = None;
        self.codec = None;
        self.remote_seid = None;
        self.tried_seps = 0;
        self.next_packet = None;
        self.pcm.clear();
        self.underrun_reported = false;
        self.awaiting_configuration = false;
    }

    /// Clears connection-scoped state while leaving a queued SDP disconnect
    /// action intact for the caller to poll.
    fn clear_connection_state(&mut self) {
        self.stop_stream();
        self.handle = None;
        self.addr = None;
        self.connect_requested = false;
        self.awaiting_security = false;
        self.initiated = false;
        self.remote_record = None;
        self.state = SourceState::Idle;
    }

    fn reset_link(&mut self) {
        self.discovery.reset();
        self.clear_connection_state();
    }

    fn advance_deadline(&self, frames: usize, samples_per_frame: u32, sample_rate: u32) -> Instant {
        let duration = packet_duration(frames, samples_per_frame, sample_rate);
        let base = self.next_packet.unwrap_or(self.now);
        let next = base.wrapping_add(duration);
        let late = duration.as_micros().saturating_mul(2);
        if Instant::reached(self.now, next) && self.now.elapsed_since(next).as_micros() > late {
            self.now.wrapping_add(duration)
        } else {
            next
        }
    }

    fn fail(&mut self, error: Error) {
        warn!("a2dp", "source error");
        self.emit(A2dpEvent::Error(error));
        self.recover_after_failure();
    }

    /// Returns the source to a recoverable state after a failed procedure.
    fn recover_after_failure(&mut self) {
        self.pending = None;
        self.encoder = None;
        self.codec = None;
        self.next_packet = None;
        self.underrun_reported = false;
        self.pcm.clear();
        self.tried_seps = 0;
        self.connect_requested = false;
        self.awaiting_configuration = false;
        let forced = self.state == SourceState::Aborting
            || self
                .avdtp
                .stream()
                .is_some_and(|stream| stream.state == StreamState::Aborting);
        if forced {
            let _ = self.avdtp.disconnect();
            self.remote_seid = None;
            self.awaiting_security = false;
            self.initiated = false;
            self.state = SourceState::Idle;
            return;
        }
        let seid = self
            .remote_seid
            .or_else(|| self.avdtp.stream().map(|stream| stream.remote_seid));
        let has_active = self.avdtp.stream().is_some();
        if let Some(seid) = seid
            && has_active
        {
            match self.avdtp.abort(self.now, seid) {
                Ok(()) => {
                    self.remote_seid = Some(seid);
                    self.state = SourceState::Aborting;
                    return;
                }
                Err(Error::WouldBlock) => {
                    let deadline = self.now.wrapping_add(self.config.avdtp.response_timeout);
                    self.pending = Some(Deferred {
                        action: SourceAction::Abort { seid },
                        retry_at: self.now.wrapping_add(START_RETRY),
                        deadline,
                    });
                    self.remote_seid = Some(seid);
                    self.state = SourceState::Aborting;
                    return;
                }
                Err(_) => {}
            }
        }
        self.remote_seid = None;
        if let Some(handle) = self.handle {
            self.discovery.abort(handle);
        }
        if self.avdtp.signaling_cid().is_none() {
            self.initiated = false;
        }
        self.awaiting_security = false;
        self.state = SourceState::Idle;
    }

    fn emit(&mut self, event: A2dpEvent) {
        if self.events.push_back(event).is_err() {
            warn!("a2dp", "event queue full", text("event dropped"));
            self.events_dropped = self.events_dropped.saturating_add(1);
        }
    }
}

fn packet_duration(frames: usize, samples_per_frame: u32, sample_rate: u32) -> Duration {
    let samples = (frames as u64).saturating_mul(u64::from(samples_per_frame));
    Duration::from_micros(samples.saturating_mul(1_000_000) / u64::from(sample_rate.max(1)))
}

fn earlier(a: Option<Instant>, b: Instant) -> Instant {
    match a {
        Some(a) if Instant::reached(a, b) => b,
        Some(a) => a,
        None => b,
    }
}

// Keep the well-known UUID constants in this module's public surface for
// applications that configure discovery themselves.
pub use well_known::{A2DP_SINK, A2DP_SOURCE};

/// A source that uses the default buffer sizes.
/// A source that uses the default media packet size.
pub type DefaultSource<'a> = A2dpSource<'a, DEFAULT_MEDIA_LEN>;

impl<'a, const MEDIA_LEN: usize> bt_classic_core::ActionSource for A2dpSource<'a, MEDIA_LEN> {
    type Action<'b>
        = L2capAction<'b>
    where
        Self: 'b;

    fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        A2dpSource::poll_action(self)
    }
}

impl<'a, const MEDIA_LEN: usize> Registrar for A2dpSource<'a, MEDIA_LEN> {
    fn register<S: HostOps>(&self, stack: &mut S, owner: OwnerId) -> Result<(), Error> {
        self.register_psms(stack, owner).map_err(Error::Core)
    }
}

impl<'a, const MEDIA_LEN: usize> Timeline for A2dpSource<'a, MEDIA_LEN> {
    fn handle_timeout(&mut self, now: Instant) {
        A2dpSource::handle_timeout(self, now);
    }

    fn next_deadline(&self) -> Option<Instant> {
        A2dpSource::next_deadline(self)
    }
}

impl<'a, const MEDIA_LEN: usize> CoreEventHandler for A2dpSource<'a, MEDIA_LEN> {
    type Error = Error;

    fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Self::Error> {
        A2dpSource::handle_core_event(self, now, event)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AVDTP_PSM;
    use bt_classic_core::sdp::SDP_PSM;
    use bt_classic_core::{SecurityRequirements, SecurityState};

    fn source_with<const PCM: usize, const MEDIA: usize>(
        config: SourceConfig,
    ) -> A2dpSource<'static, MEDIA> {
        let storage = std::boxed::Box::leak(std::boxed::Box::new([0i16; PCM]));
        A2dpSource::new(config, PcmRing::new(storage)).unwrap()
    }

    #[test]
    fn configuration_validation() {
        assert!(SourceConfig::default().validate().is_ok());
        assert!(
            SourceConfig {
                payload_type: 0x80,
                ..SourceConfig::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            SourceConfig {
                frames_per_packet: 15,
                ..SourceConfig::default()
            }
            .validate()
            .is_ok()
        );
        assert!(
            SourceConfig {
                frames_per_packet: 16,
                ..SourceConfig::default()
            }
            .validate()
            .is_err()
        );
        for avdtp in [
            SessionConfig {
                signaling_mtu: avdtp::MIN_L2CAP_MTU - 1,
                ..SessionConfig::default()
            },
            SessionConfig {
                media_mtu: avdtp::MIN_L2CAP_MTU - 1,
                ..SessionConfig::default()
            },
        ] {
            assert!(
                SourceConfig {
                    avdtp,
                    ..SourceConfig::default()
                }
                .validate()
                .is_err(),
                "A2DP MTUs below 335 bytes must be rejected"
            );
        }
    }

    #[test]
    fn media_buffer_must_hold_the_configured_packet() {
        let storage = std::boxed::Box::leak(std::boxed::Box::new([0i16; 8]));
        let result = A2dpSource::<128>::new(SourceConfig::default(), PcmRing::new(storage));
        assert!(matches!(result, Err(Error::InvalidParameter)));

        let storage = std::boxed::Box::leak(std::boxed::Box::new([0i16; 8]));
        let config = SourceConfig {
            max_media_packet: 128,
            ..SourceConfig::default()
        };
        assert!(A2dpSource::<128>::new(config, PcmRing::new(storage)).is_ok());
    }

    #[test]
    fn a_pending_start_retries_on_a_bounded_deadline() {
        let mut source = source_with::<8, 672>(SourceConfig::default());
        source.now = Instant::from_micros(1_000);
        source.pending = Some(Deferred {
            action: SourceAction::Start { seid: 1 },
            retry_at: source.now.wrapping_add(START_RETRY),
            deadline: source.now.wrapping_add(Duration::from_secs(30)),
        });
        assert_eq!(
            source.next_deadline(),
            Some(Instant::from_micros(1_000 + 5_000))
        );
    }

    #[test]
    fn write_pcm_is_bounded() {
        let mut source = source_with::<8, 672>(SourceConfig::default());
        assert_eq!(source.write_pcm(&[1, 2, 3, 4]).unwrap(), 4);
        assert_eq!(source.write_pcm(&[5, 6, 7, 8, 9, 10]).unwrap(), 4);
    }

    #[test]
    fn write_pcm_reports_overrun() {
        let mut source = source_with::<8, 672>(SourceConfig::default());
        source.handle = Some(ConnHandle::new(1).unwrap());

        assert_eq!(source.write_pcm(&[0i16; 20]).unwrap(), 8);
        assert!(matches!(
            source.poll_event(),
            Some(A2dpEvent::PcmOverrun { frames: 6, .. })
        ));
    }

    #[test]
    fn pacing_keeps_cadence_but_resynchronizes_when_far_behind() {
        let mut source = source_with::<8, 672>(SourceConfig::default());
        source.next_packet = Some(Instant::from_micros(10_000));
        source.now = Instant::from_micros(5_000);
        assert_eq!(
            source.advance_deadline(1, 128, 44_100),
            Instant::from_micros(10_000 + 2_902)
        );

        source.next_packet = Some(Instant::from_micros(1_000));
        source.now = Instant::from_micros(100_000);
        assert_eq!(
            source.advance_deadline(1, 128, 44_100),
            Instant::from_micros(100_000 + 2_902)
        );
    }

    #[test]
    fn pacing_uses_the_negotiated_samples_per_frame() {
        let mut source = source_with::<8, 672>(SourceConfig::default());
        source.next_packet = Some(Instant::ZERO);
        // 16 blocks × 4 subbands = 64 samples per frame at 44.1 kHz.
        assert_eq!(
            source.advance_deadline(1, 64, 44_100),
            Instant::from_micros(1_451)
        );
    }

    #[test]
    fn sdp_inputs_are_not_forwarded_to_avdtp() {
        let mut source = source_with::<8, 672>(SourceConfig::default());
        let handle = ConnHandle::new(1).unwrap();
        source
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capChannelOpened {
                    handle,
                    cid: bt_classic_core::ChannelId::new(0x40).unwrap(),
                    psm: SDP_PSM,
                    mtu: 672,
                    direction: bt_classic_core::ChannelDirection::Outbound,
                },
            )
            .unwrap();
    }

    #[test]
    fn an_inbound_signaling_channel_is_left_to_the_peer() {
        let mut source = source_with::<8, 672>(SourceConfig::default());
        let handle = ConnHandle::new(1).unwrap();
        let cid = bt_classic_core::ChannelId::new(0x40).unwrap();

        source
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capChannelRequest {
                    handle,
                    cid,
                    psm: avdtp::AVDTP_PSM,
                },
            )
            .unwrap();
        assert!(matches!(
            source.poll_action(),
            Some(L2capAction::Accept { .. })
        ));

        source
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capChannelOpened {
                    handle,
                    cid,
                    psm: avdtp::AVDTP_PSM,
                    mtu: 672,
                    direction: bt_classic_core::ChannelDirection::Inbound,
                },
            )
            .unwrap();

        // The peer drives discovery on its channel; the source must wait for
        // its commands instead of sending Discover itself.
        assert!(source.poll_action().is_none());
        source
            .connect_direct(Instant::ZERO, handle, BdAddr::NULL)
            .unwrap();
        assert!(
            source.poll_action().is_none(),
            "a connect racing the peer's channel must not start discovery"
        );
    }

    #[test]
    fn security_requirement_is_retried_after_the_link_is_secured() {
        let config = SourceConfig {
            avdtp: SessionConfig {
                security: SecurityRequirements::authenticated(),
                ..SessionConfig::default()
            },
            ..SourceConfig::default()
        };
        let mut source = source_with::<8, 672>(config);
        let handle = ConnHandle::new(1).unwrap();
        source
            .connect_direct(Instant::ZERO, handle, BdAddr::NULL)
            .unwrap();
        assert_eq!(source.state(), SourceState::WaitingForSecurity);
        assert!(matches!(
            source.poll_event(),
            Some(A2dpEvent::SecurityRequired { .. })
        ));
        assert!(source.poll_action().is_none());

        source
            .handle_core_event(
                Instant::ZERO,
                &Event::AuthenticationComplete {
                    handle: Some(handle),
                    addr: BdAddr::NULL,
                    status: bt_core::Status::SUCCESS,
                    security: SecurityState {
                        authenticated: true,
                        ..SecurityState::NONE
                    },
                },
            )
            .unwrap();
        assert!(matches!(
            source.poll_action(),
            Some(L2capAction::Connect { psm: AVDTP_PSM, .. })
        ));
    }

    fn inbound_signaling(
        source: &mut A2dpSource<'static, 672>,
    ) -> (ConnHandle, bt_classic_core::ChannelId) {
        let handle = ConnHandle::new(1).unwrap();
        let signaling = bt_classic_core::ChannelId::new(0x40).unwrap();
        source
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capChannelRequest {
                    handle,
                    cid: signaling,
                    psm: AVDTP_PSM,
                },
            )
            .unwrap();
        source
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capChannelOpened {
                    handle,
                    cid: signaling,
                    psm: AVDTP_PSM,
                    mtu: 672,
                    direction: bt_classic_core::ChannelDirection::Inbound,
                },
            )
            .unwrap();
        while source.poll_action().is_some() {}
        while source.poll_event().is_some() {}
        source.handle = Some(handle);
        (handle, signaling)
    }

    #[test]
    fn inbound_set_configuration_is_validated_before_accepting() {
        let mut source = source_with::<64, 672>(SourceConfig::default());
        let (handle, signaling) = inbound_signaling(&mut source);
        // Media Transport + SBC Media Codec requesting MPEG audio (codec 0x01).
        let rejected = [
            0x60,
            avdtp::SignalId::SetConfiguration.as_raw(),
            0x04,
            0x08,
            0x01,
            0x00,
            0x07,
            0x06,
            0x00,
            0x01,
            0x18,
            0x4a,
            0x11,
            0x11,
        ];
        source
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capData {
                    handle,
                    cid: signaling,
                    data: &rejected,
                },
            )
            .unwrap();
        match source.poll_action().expect("set configuration reject") {
            L2capAction::Send { data, .. } => {
                assert_eq!(data, &[0x63, 0x03, 0x07, 0xC2]);
            }
            other => panic!("unexpected action {other:?}"),
        }
        assert!(source.codec().is_none());
        assert!(source.avdtp.stream().is_none());
        assert_eq!(source.avdtp.local_seps()[0].state, avdtp::StreamState::Idle);
        while let Some(event) = source.poll_event() {
            assert!(!matches!(event, A2dpEvent::Configured { .. }));
        }
    }

    #[test]
    fn inbound_set_configuration_adopts_the_exact_requested_configuration() {
        let mut source = source_with::<64, 672>(SourceConfig::default());
        let (handle, signaling) = inbound_signaling(&mut source);
        let accepted = [
            0x60,
            avdtp::SignalId::SetConfiguration.as_raw(),
            0x04,
            0x08,
            0x01,
            0x00,
            0x07,
            0x06,
            0x00,
            0x00,
            0x18,
            0x4a,
            0x11,
            0x11,
        ];
        source
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capData {
                    handle,
                    cid: signaling,
                    data: &accepted,
                },
            )
            .unwrap();
        match source.poll_action().expect("set configuration accept") {
            L2capAction::Send { data, .. } => assert_eq!(data, &[0x62, 0x03]),
            other => panic!("unexpected action {other:?}"),
        }
        let expected = bt_classic_sbc::Config {
            frequency: bt_classic_sbc::SamplingFrequency::Hz48000,
            channel_mode: bt_classic_sbc::ChannelMode::Mono,
            blocks: bt_classic_sbc::Blocks::Eight,
            subbands: bt_classic_sbc::Subbands::Four,
            allocation: bt_classic_sbc::AllocationMethod::Snr,
            bitpool: 17,
        };
        assert_eq!(source.codec().map(|codec| codec.sbc), Some(expected));
        assert!(matches!(
            source.poll_event(),
            Some(A2dpEvent::Configured { codec, .. }) if codec.sbc == expected
        ));
    }

    fn connected(handle: ConnHandle, addr: BdAddr) -> Event<'static> {
        Event::Connected {
            handle,
            addr,
            role: bt_core::Role::Central,
            encryption: Default::default(),
        }
    }

    #[test]
    fn connect_requires_the_requested_peer_address() {
        let mut source = source_with::<8, 672>(SourceConfig::default());
        let handle = ConnHandle::new(1).unwrap();
        let peer_a = BdAddr::new([1, 0, 0, 0, 0, 0]);
        let peer_b = BdAddr::new([2, 0, 0, 0, 0, 0]);
        source
            .handle_core_event(Instant::ZERO, &connected(handle, peer_a))
            .unwrap();
        while source.poll_event().is_some() {}

        source.connect(Instant::ZERO, peer_b).unwrap();
        assert_eq!(source.state(), SourceState::WaitingForLink);
        assert!(source.poll_action().is_none());

        // A different peer connecting while the request is pending is ignored.
        source
            .handle_core_event(Instant::ZERO, &connected(handle, peer_a))
            .unwrap();
        assert_eq!(source.state(), SourceState::WaitingForLink);
        assert!(source.poll_action().is_none());

        let target = ConnHandle::new(2).unwrap();
        source
            .handle_core_event(Instant::ZERO, &connected(target, peer_b))
            .unwrap();
        assert_eq!(source.state(), SourceState::Discovering);
        assert!(matches!(
            source.poll_action(),
            Some(L2capAction::SdpConnect { handle }) if handle == target
        ));
    }

    #[test]
    fn disconnect_cancels_a_pending_connect_and_forgets_the_link() {
        let mut source = source_with::<8, 672>(SourceConfig::default());
        let handle = ConnHandle::new(1).unwrap();
        let peer = BdAddr::new([1, 0, 0, 0, 0, 0]);
        source.connect(Instant::ZERO, peer).unwrap();
        assert_eq!(source.state(), SourceState::WaitingForLink);
        source.disconnect(Instant::ZERO).unwrap();
        assert_eq!(source.state(), SourceState::Idle);
        assert!(source.handle.is_none());
        assert!(source.addr.is_none());

        source
            .handle_core_event(Instant::ZERO, &connected(handle, peer))
            .unwrap();
        assert_eq!(source.state(), SourceState::Idle);
        assert!(source.poll_action().is_none());
    }

    #[test]
    fn acl_disconnect_emits_one_disconnected_event() {
        let mut source = source_with::<8, 672>(SourceConfig::default());
        let handle = ConnHandle::new(1).unwrap();
        source.handle = Some(handle);
        source
            .handle_core_event(
                Instant::ZERO,
                &Event::Disconnected {
                    handle,
                    addr: BdAddr::NULL,
                    reason: bt_core::Status::SUCCESS,
                },
            )
            .unwrap();
        let mut disconnected = 0;
        while let Some(event) = source.poll_event() {
            if matches!(event, A2dpEvent::Disconnected { .. }) {
                disconnected += 1;
            }
        }
        assert_eq!(disconnected, 1);
    }

    #[test]
    fn media_channel_loss_stops_streaming() {
        let mut source = source_with::<8, 672>(SourceConfig::default());
        let handle = ConnHandle::new(1).unwrap();
        source.handle = Some(handle);
        source.state = SourceState::Streaming;
        source.next_packet = Some(Instant::ZERO);
        source.handle_avdtp_event(avdtp::Event::MediaClosed {
            cid: bt_classic_core::ChannelId::new(0x40).unwrap(),
            reason: bt_core::Status::SUCCESS,
        });
        assert_eq!(source.state(), SourceState::Idle);
        assert!(source.next_packet.is_none());
        assert!(source.next_deadline().is_none());
    }

    #[test]
    fn core_security_required_is_reported_for_the_tracked_link() {
        let mut source = source_with::<8, 672>(SourceConfig::default());
        let handle = ConnHandle::new(1).unwrap();
        source.handle = Some(handle);
        source
            .handle_core_event(
                Instant::ZERO,
                &Event::SecurityRequired {
                    handle,
                    addr: bt_core::addr::BdAddr::NULL,
                    psm: AVDTP_PSM,
                    requirements: SecurityRequirements::authenticated(),
                },
            )
            .unwrap();
        assert!(matches!(
            source.poll_event(),
            Some(A2dpEvent::SecurityRequired { handle: reported, .. }) if reported == handle
        ));
    }

    fn command_packet(
        transaction: u8,
        signal: avdtp::SignalId,
        body: avdtp::Body<'_>,
        out: &mut [u8],
    ) -> usize {
        let header = avdtp::Header::new(
            transaction,
            avdtp::PacketType::Single,
            avdtp::MessageType::Command,
        )
        .unwrap();
        let mut body_buf = [0u8; 64];
        let body_len = avdtp::signal::encode_body(&mut body_buf, body).unwrap();
        avdtp::signal::encode_single(out, header, Some(signal), &body_buf[..body_len]).unwrap()
    }

    fn response_packet(
        transaction: u8,
        signal: avdtp::SignalId,
        body: avdtp::Body<'_>,
        out: &mut [u8],
    ) -> usize {
        let header = avdtp::Header::new(
            transaction,
            avdtp::PacketType::Single,
            avdtp::MessageType::Accept,
        )
        .unwrap();
        let mut body_buf = [0u8; 64];
        let body_len = avdtp::signal::encode_body(&mut body_buf, body).unwrap();
        avdtp::signal::encode_single(out, header, Some(signal), &body_buf[..body_len]).unwrap()
    }

    fn drain_source_actions(source: &mut A2dpSource<'static, 672>, handle: ConnHandle) {
        loop {
            let sent = match source.poll_action() {
                Some(L2capAction::Send { cid, .. }) => Some(cid),
                Some(_) => None,
                None => break,
            };
            if let Some(cid) = sent {
                source
                    .handle_core_event(Instant::ZERO, &Event::L2capTxReady { cid })
                    .unwrap();
                let _ = handle;
            }
        }
    }

    fn peer_configured_source() -> (
        A2dpSource<'static, 672>,
        ConnHandle,
        bt_classic_core::ChannelId,
    ) {
        let mut source = source_with::<64, 672>(SourceConfig::default());
        let (handle, signaling) = inbound_signaling(&mut source);
        let config = bt_classic_sbc::Config {
            frequency: bt_classic_sbc::SamplingFrequency::Hz44100,
            channel_mode: bt_classic_sbc::ChannelMode::JointStereo,
            blocks: bt_classic_sbc::Blocks::Sixteen,
            subbands: bt_classic_sbc::Subbands::Eight,
            allocation: bt_classic_sbc::AllocationMethod::Loudness,
            bitpool: 35,
        };
        let mut caps = [0u8; MAX_SBC_CAPABILITIES_LEN];
        let caps_len = encode_sbc_capabilities(
            &bt_classic_sbc::Capabilities::from_config(config),
            false,
            &mut caps,
        )
        .unwrap();
        let mut packet = [0u8; 128];
        let len = command_packet(
            1,
            avdtp::SignalId::SetConfiguration,
            avdtp::Body::Configuration {
                acp_seid: source.local_seid,
                int_seid: Some(2),
                capabilities: &caps[..caps_len],
            },
            &mut packet,
        );
        source
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capData {
                    handle,
                    cid: signaling,
                    data: &packet[..len],
                },
            )
            .unwrap();
        drain_source_actions(&mut source, handle);
        while source.poll_event().is_some() {}
        (source, handle, signaling)
    }

    fn peer_opens_source(
        source: &mut A2dpSource<'static, 672>,
        handle: ConnHandle,
        signaling: bt_classic_core::ChannelId,
    ) {
        let mut packet = [0u8; 32];
        let len = command_packet(
            2,
            avdtp::SignalId::Open,
            avdtp::Body::Seid(source.local_seid),
            &mut packet,
        );
        source
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capData {
                    handle,
                    cid: signaling,
                    data: &packet[..len],
                },
            )
            .unwrap();
        drain_source_actions(source, handle);
    }

    #[test]
    fn sdp_failure_emits_error_and_returns_to_idle() {
        let mut source = source_with::<8, 672>(SourceConfig::default());
        let handle = ConnHandle::new(1).unwrap();
        let peer = BdAddr::new([1, 0, 0, 0, 0, 0]);
        source.connect(Instant::ZERO, peer).unwrap();
        source
            .handle_core_event(Instant::ZERO, &connected(handle, peer))
            .unwrap();
        while source.poll_event().is_some() {}
        assert_eq!(source.state(), SourceState::Discovering);
        assert!(matches!(
            source.poll_action(),
            Some(L2capAction::SdpConnect { handle: target }) if target == handle
        ));
        source
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capChannelOpened {
                    handle,
                    cid: bt_classic_core::ChannelId::new(0x40).unwrap(),
                    psm: SDP_PSM,
                    mtu: 672,
                    direction: bt_classic_core::ChannelDirection::Outbound,
                },
            )
            .unwrap();
        assert!(matches!(
            source.poll_action(),
            Some(L2capAction::SdpSearch { .. })
        ));
        source
            .handle_core_event(
                Instant::ZERO,
                &Event::SdpError {
                    handle,
                    error: bt_classic_core::SdpError::Malformed,
                },
            )
            .unwrap();
        assert_eq!(source.state(), SourceState::Idle);
        assert!(matches!(
            source.poll_event(),
            Some(A2dpEvent::Error(Error::Sdp(_)))
        ));
    }

    #[test]
    fn peer_initiated_stream_reports_open_and_can_start() {
        let (mut source, handle, signaling) = peer_configured_source();
        assert_eq!(source.state(), SourceState::Configured);

        peer_opens_source(&mut source, handle, signaling);
        assert_eq!(source.state(), SourceState::Open);
        // The source is ACP here: it must not start automatically.
        while let Some(action) = source.poll_action() {
            if let L2capAction::Send { data, .. } = action {
                assert_ne!(data[1] & 0x3f, avdtp::SignalId::Start.as_raw());
            }
        }

        // The source may initiate Start itself once the stream is open.
        source.start(Instant::ZERO).unwrap();
        let media = bt_classic_core::ChannelId::new(0x41).unwrap();
        source
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capChannelRequest {
                    handle,
                    cid: media,
                    psm: AVDTP_PSM,
                },
            )
            .unwrap();
        source
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capChannelOpened {
                    handle,
                    cid: media,
                    psm: AVDTP_PSM,
                    mtu: 672,
                    direction: bt_classic_core::ChannelDirection::Inbound,
                },
            )
            .unwrap();
        let start = loop {
            match source.poll_action() {
                Some(L2capAction::Send { data, .. })
                    if data[1] & 0x3f == avdtp::SignalId::Start.as_raw() =>
                {
                    break data.to_vec();
                }
                Some(_) => {}
                None => panic!("the source did not send Start"),
            }
        };
        let label = start[0] >> 4;
        let mut packet = [0u8; 16];
        let len = response_packet(
            label,
            avdtp::SignalId::Start,
            avdtp::Body::Empty,
            &mut packet,
        );
        source
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capData {
                    handle,
                    cid: signaling,
                    data: &packet[..len],
                },
            )
            .unwrap();
        assert_eq!(source.state(), SourceState::Streaming);
    }

    #[test]
    fn reconfigure_keeps_open_state_and_does_not_reopen() {
        let (mut source, handle, signaling) = peer_configured_source();
        peer_opens_source(&mut source, handle, signaling);
        assert_eq!(source.state(), SourceState::Open);

        let config = bt_classic_sbc::Config {
            frequency: bt_classic_sbc::SamplingFrequency::Hz48000,
            channel_mode: bt_classic_sbc::ChannelMode::Mono,
            blocks: bt_classic_sbc::Blocks::Eight,
            subbands: bt_classic_sbc::Subbands::Four,
            allocation: bt_classic_sbc::AllocationMethod::Snr,
            bitpool: 17,
        };
        let mut caps = [0u8; MAX_SBC_CAPABILITIES_LEN];
        let caps_len = encode_reconfigure_sbc_capabilities(
            &bt_classic_sbc::Capabilities::from_config(config),
            &mut caps,
        )
        .unwrap();
        let mut packet = [0u8; 128];
        let len = command_packet(
            3,
            avdtp::SignalId::Reconfigure,
            avdtp::Body::Configuration {
                acp_seid: source.local_seid,
                int_seid: None,
                capabilities: &caps[..caps_len],
            },
            &mut packet,
        );
        source
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capData {
                    handle,
                    cid: signaling,
                    data: &packet[..len],
                },
            )
            .unwrap();
        assert_eq!(source.state(), SourceState::Open);
        assert_eq!(source.codec().map(|codec| codec.sbc), Some(config));
        while let Some(event) = source.poll_event() {
            assert!(!matches!(event, A2dpEvent::Error(_)), "{event:?}");
            assert!(matches!(event, A2dpEvent::Configured { .. }));
        }
        while let Some(action) = source.poll_action() {
            if let L2capAction::Send { data, .. } = action {
                assert_ne!(data[1] & 0x3f, avdtp::SignalId::Open.as_raw());
            }
        }
    }

    #[test]
    fn close_waits_for_the_peer_before_returning_to_idle() {
        let (mut source, handle, signaling) = peer_configured_source();
        peer_opens_source(&mut source, handle, signaling);
        while source.poll_event().is_some() {}

        source.close(Instant::ZERO).unwrap();
        assert_eq!(source.state(), SourceState::Closing);
        let close = loop {
            match source.poll_action() {
                Some(L2capAction::Send { data, .. })
                    if data[1] & 0x3f == avdtp::SignalId::Close.as_raw() =>
                {
                    break data.to_vec();
                }
                Some(_) => {}
                None => panic!("the source did not send Close"),
            }
        };
        assert_eq!(source.state(), SourceState::Closing);
        let label = close[0] >> 4;
        let mut packet = [0u8; 16];
        let len = response_packet(
            label,
            avdtp::SignalId::Close,
            avdtp::Body::Empty,
            &mut packet,
        );
        source
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capData {
                    handle,
                    cid: signaling,
                    data: &packet[..len],
                },
            )
            .unwrap();
        assert_eq!(source.state(), SourceState::Idle);
        assert!(
            source
                .poll_event()
                .is_some_and(|event| matches!(event, A2dpEvent::Closed { .. }))
        );
    }

    #[test]
    fn close_during_discovery_cancels_setup() {
        let mut source = source_with::<8, 672>(SourceConfig::default());
        let handle = ConnHandle::new(1).unwrap();
        let peer = BdAddr::new([1, 0, 0, 0, 0, 0]);
        source.connect(Instant::ZERO, peer).unwrap();
        source
            .handle_core_event(Instant::ZERO, &connected(handle, peer))
            .unwrap();
        while source.poll_event().is_some() {}
        assert_eq!(source.state(), SourceState::Discovering);
        source.close(Instant::ZERO).unwrap();
        assert_eq!(source.state(), SourceState::Idle);
        assert!(!source.discovery.is_active());
        // A late SDP completion must not resume the cancelled setup.
        source
            .handle_core_event(
                Instant::ZERO,
                &Event::SdpComplete {
                    handle,
                    total_records: 0,
                },
            )
            .unwrap();
        assert_eq!(source.state(), SourceState::Idle);
        assert!(source.pending.is_none());
    }

    #[test]
    fn stream_loss_and_signaling_close_emit_events() {
        let mut source = source_with::<8, 672>(SourceConfig::default());
        let handle = ConnHandle::new(1).unwrap();
        let config = bt_classic_sbc::Config {
            frequency: bt_classic_sbc::SamplingFrequency::Hz44100,
            channel_mode: bt_classic_sbc::ChannelMode::JointStereo,
            blocks: bt_classic_sbc::Blocks::Sixteen,
            subbands: bt_classic_sbc::Subbands::Eight,
            allocation: bt_classic_sbc::AllocationMethod::Loudness,
            bitpool: 35,
        };
        source.handle = Some(handle);
        source.codec = Some(CodecConfig::sbc(config));
        source.state = SourceState::Streaming;
        source.handle_avdtp_event(avdtp::Event::Aborted {
            local_seid: 1,
            remote_seid: 2,
        });
        assert_eq!(source.state(), SourceState::Idle);
        assert!(matches!(
            source.poll_event(),
            Some(A2dpEvent::Aborted { handle: reported }) if reported == handle
        ));

        source.codec = Some(CodecConfig::sbc(config));
        source.state = SourceState::Streaming;
        source.handle_avdtp_event(avdtp::Event::MediaClosed {
            cid: bt_classic_core::ChannelId::new(0x40).unwrap(),
            reason: bt_core::Status::SUCCESS,
        });
        assert_eq!(source.state(), SourceState::Idle);
        assert!(matches!(
            source.poll_event(),
            Some(A2dpEvent::MediaClosed { handle: reported, .. }) if reported == handle
        ));

        source.handle_avdtp_event(avdtp::Event::SignalingClosed {
            handle,
            reason: bt_core::Status::SUCCESS,
        });
        assert!(matches!(
            source.poll_event(),
            Some(A2dpEvent::SignalingClosed { handle: reported, .. }) if reported == handle
        ));
    }

    #[test]
    fn deferred_command_times_out_and_recovers() {
        let mut source = source_with::<8, 672>(SourceConfig::default());
        let handle = ConnHandle::new(1).unwrap();
        source.handle = Some(handle);
        source.state = SourceState::Negotiating;
        source.pending = Some(Deferred {
            action: SourceAction::Discover,
            retry_at: Instant::ZERO,
            deadline: Instant::from_micros(100),
        });
        source.handle_timeout(Instant::from_micros(200));
        assert_eq!(source.state(), SourceState::Idle);
        assert!(matches!(
            source.poll_event(),
            Some(A2dpEvent::Error(Error::Timeout))
        ));
    }
}
