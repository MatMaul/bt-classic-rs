//! The A2DP sink facade: AVDTP setup, RTP reception, SBC decoding, and PCM
//! output buffering.

use bt_core::{debug, info, warn};

use bt_classic_core::pcm::PcmRing;
use bt_classic_core::{
    ChannelId, CoreEventHandler, Event, HostOps, L2capAction, L2capEvent, LinkEvent, OwnerId, Psm,
    Registrar, Timeline,
};
use bt_classic_sbc::{Decoder, Preferences};
use bt_core::collections::Deque;
use bt_core::{BdAddr, ConnHandle, Duration, Error as CoreError, Instant};

use crate::START_RETRY;
use crate::avdtp::{
    self, MediaType, ProtocolError, RejectDetail, SepType, Session, SessionConfig, StreamState,
};
use crate::error::Error;
use crate::profile::{
    A2dpEvent, CodecConfig, MAX_EVENTS, MAX_SBC_CAPABILITIES_LEN, SdpDiscovery,
    encode_sbc_capabilities,
};
use crate::rtp;

/// Recommended capacity of the caller-provided sink PCM ring, in samples.
///
/// The ring is bounded by the slice passed to the facade, so this is only a
/// suggested length. 8192 interleaved samples cover about 93 ms of 44.1 kHz
/// stereo audio.
pub const DEFAULT_PCM_SAMPLES: usize = 8192;

/// The default reordering window, in RTP timestamp units.
///
/// This is eight 16-block/8-subband frames, or about 23 ms at 44.1 kHz. It is
/// a configuration default, not a derived codec property; callers can scale it
/// for other SBC configurations.
pub const DEFAULT_JITTER_TARGET: u32 = 128 * 8;

/// How soon to retry a delay report that hit a busy signaling channel.
const DELAY_RETRY_INTERVAL: Duration = Duration::from_millis(20);

/// The sink stream state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum SinkState {
    /// No link or stream is active.
    Idle,
    /// `listen` or `connect` was requested and the ACL handle is unknown.
    WaitingForLink,
    /// Waiting for an inbound AVDTP signaling channel.
    Listening,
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
    /// The media transport channel is opening.
    Opening,
    /// Audio is streaming.
    Streaming,
    /// The stream is open but suspended.
    Suspended,
}

/// Sink configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SinkConfig {
    /// AVDTP session configuration, including security and media MTU.
    pub avdtp: SessionConfig,
    /// Local SBC capabilities advertised through AVDTP.
    pub local_capabilities: bt_classic_sbc::Capabilities,
    /// Codec preferences used when the sink initiates setup.
    pub preferences: Preferences,
    /// Expected RTP payload type.
    pub payload_type: u8,
    /// Reordering window in RTP timestamp units.
    pub jitter_target: u32,
}

impl Default for SinkConfig {
    fn default() -> Self {
        Self {
            avdtp: SessionConfig::default(),
            local_capabilities: bt_classic_sbc::Capabilities::a2dp_mandatory(),
            preferences: Preferences::default(),
            payload_type: rtp::DEFAULT_PAYLOAD_TYPE,
            jitter_target: DEFAULT_JITTER_TARGET,
        }
    }
}

impl SinkConfig {
    /// Validates the configuration.
    pub fn validate(&self) -> Result<(), Error> {
        self.avdtp.validate()?;
        if self.payload_type > 0x7f || self.local_capabilities.validate().is_err() {
            return Err(Error::InvalidParameter);
        }
        Ok(())
    }
}

/// Counters describing sink reception quality.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct SinkStats {
    /// RTP packets accepted and decoded.
    pub received: u32,
    /// SBC frames reported lost by sequence or timestamp gaps.
    pub lost: u32,
    /// Packets dropped because they arrived after the jitter window.
    pub late: u32,
    /// Packets accepted out of sequence order.
    pub reordered: u32,
    /// Packets that failed RTP or SBC validation.
    pub malformed: u32,
    /// PCM frames dropped because the output ring was full.
    pub overruns: u32,
}

/// A sans-IO A2DP sink.
///
/// The decoded PCM ring borrows caller-provided storage through [`PcmRing`], so
/// the application can place it in a `static`, a `StaticCell`, or DMA-capable
/// memory. The ring capacity is the slice length.
pub struct A2dpSink<'a> {
    config: SinkConfig,
    avdtp: Session,
    discovery: SdpDiscovery,
    local_seid: u8,
    remote_seid: Option<u8>,
    /// Remote endpoints already probed while looking for an SBC-capable source.
    tried_seps: u64,
    codec: Option<CodecConfig>,
    decoder: Option<Decoder>,
    now: Instant,
    handle: Option<ConnHandle>,
    addr: Option<BdAddr>,
    connect_requested: bool,
    initiated: bool,
    awaiting_security: bool,
    listening: bool,
    pending_start: bool,
    state: SinkState,
    pcm: PcmRing<'a, i16>,
    scratch: [i16; bt_classic_sbc::MAX_PCM_SAMPLES],
    last_sequence: u16,
    seen: u32,
    highest_timestamp: u32,
    have_sequence: bool,
    have_timestamp: bool,
    ssrc: Option<u32>,
    stats: SinkStats,
    /// The most recent delay requested by the application, in tenths of a
    /// millisecond. `None` reports the default zero delay.
    delay: Option<u16>,
    /// When the next delay report is due.
    delay_due: Option<Instant>,
    /// The delay value waiting for the peer's response.
    pending_delay: Option<u16>,
    /// The delay value last accepted by the peer for this stream.
    last_reported_delay: Option<u16>,
    /// Whether Delay Reporting was not negotiated or the peer rejected it for
    /// the current stream.
    delay_unsupported: bool,
    /// Whether the sink initiated setup and Open waits for the initial Delay
    /// Report to be sent.
    pending_open: bool,
    /// Whether the Get Capabilities fallback was used for the current remote
    /// endpoint, so Delay Reporting may be omitted from its basic capabilities.
    capabilities_fallback: bool,
    /// Whether the current Set Configuration attempt included Delay Reporting.
    attempted_delay_reporting: bool,
    events: Deque<A2dpEvent, MAX_EVENTS>,
    events_dropped: u32,
}

/// Returns whether two SBC configurations describe the same media stream.
///
/// The negotiated bitpool is a selected value within the peer's advertised
/// range; SBC frames carry their own bitpool in the header and an encoder may
/// legitimately pick another value from that range (for example when it keeps
/// a fixed bit rate across sampling frequencies). Frequency, channel mode,
/// block length, subband count, and allocation must still agree.
fn same_stream_config(actual: bt_classic_sbc::Config, negotiated: bt_classic_sbc::Config) -> bool {
    actual.frequency == negotiated.frequency
        && actual.channel_mode == negotiated.channel_mode
        && actual.blocks == negotiated.blocks
        && actual.subbands == negotiated.subbands
        && actual.allocation == negotiated.allocation
}

/// Returns whether a Set Configuration rejection targets Delay Reporting.
fn delay_reporting_rejection(error: ProtocolError, detail: Option<RejectDetail>) -> bool {
    matches!(
        detail,
        Some(RejectDetail::ServiceCategory(category))
            if category == avdtp::signal::category::DELAY_REPORTING
    ) || (detail.is_none()
        && matches!(
            error,
            ProtocolError::UnsupportedConfiguration
                | ProtocolError::InvalidCapabilities
                | ProtocolError::BadPayloadFormat
        ))
}

impl<'a> A2dpSink<'a> {
    /// Creates a sink that decodes into `pcm`.
    pub fn new(config: SinkConfig, pcm: PcmRing<'a, i16>) -> Result<Self, Error> {
        config.validate()?;
        let avdtp = Session::new(config.avdtp)?;
        let mut sink = Self {
            config,
            avdtp,
            discovery: SdpDiscovery::new(false),
            local_seid: 0,
            remote_seid: None,
            tried_seps: 0,
            codec: None,
            decoder: None,
            now: Instant::ZERO,
            handle: None,
            addr: None,
            connect_requested: false,
            initiated: false,
            awaiting_security: false,
            listening: false,
            pending_start: false,
            state: SinkState::Idle,
            pcm,
            scratch: [0; bt_classic_sbc::MAX_PCM_SAMPLES],
            last_sequence: 0,
            seen: 0,
            highest_timestamp: 0,
            have_sequence: false,
            have_timestamp: false,
            ssrc: None,
            stats: SinkStats::default(),
            delay: None,
            delay_due: None,
            pending_delay: None,
            last_reported_delay: None,
            delay_unsupported: false,
            pending_open: false,
            capabilities_fallback: false,
            attempted_delay_reporting: false,
            events: Deque::new(),
            events_dropped: 0,
        };
        let mut capabilities = [0u8; MAX_SBC_CAPABILITIES_LEN];
        let len =
            encode_sbc_capabilities(&sink.config.local_capabilities, true, &mut capabilities)?;
        sink.avdtp
            .set_capability_validator(crate::profile::validate_a2dp_capabilities);
        sink.local_seid = sink
            .avdtp
            .add_audio_sep(SepType::Sink, &capabilities[..len])?;
        Ok(sink)
    }

    /// Returns the sink configuration.
    #[must_use]
    pub const fn config(&self) -> SinkConfig {
        self.config
    }

    /// Registers the AVDTP PSM with the sink's session policy.
    pub fn register_psms(
        &self,
        stack: &mut impl bt_classic_core::HostOps,
        owner: OwnerId,
    ) -> Result<(), CoreError> {
        stack.register_psm_for(Psm::AVDTP, owner, self.config.avdtp.psm_policy())
    }

    /// Returns the current sink state.
    #[must_use]
    pub const fn state(&self) -> SinkState {
        self.state
    }

    /// Returns the negotiated codec, once configured.
    pub const fn codec(&self) -> Option<CodecConfig> {
        self.codec
    }

    /// Returns the media transport channel, once open.
    pub const fn media_cid(&self) -> Option<ChannelId> {
        self.avdtp.media_cid()
    }

    /// Returns the reception counters.
    #[must_use]
    pub const fn stats(&self) -> SinkStats {
        self.stats
    }

    /// Returns whether the sink is accepting an inbound stream.
    ///
    /// This mirrors the internal flag that [`Self::listen`] sets and
    /// [`Self::disconnect`] clears, so callers do not need to track it.
    #[must_use]
    pub const fn is_listening(&self) -> bool {
        self.listening
    }

    /// Returns the number of buffered PCM frames (samples per channel).
    #[must_use]
    pub fn buffered_frames(&self) -> usize {
        let channels = self.codec.map_or(2, |codec| codec.channels()).max(1);
        self.pcm.len() / channels
    }

    /// Returns the AVDTP session for advanced use.
    #[must_use]
    pub const fn session(&self) -> &Session {
        &self.avdtp
    }

    /// Starts listening for an inbound stream.
    pub fn listen(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if !matches!(self.state, SinkState::Idle) {
            return Err(Error::UnexpectedState);
        }
        self.listening = true;
        self.state = if self.handle.is_some() {
            SinkState::Listening
        } else {
            SinkState::WaitingForLink
        };
        Ok(())
    }

    /// Reports the sink's current audio delay to the source, in tenths of a
    /// millisecond.
    ///
    /// Delay Reports are sent only from a sink to a source. This requires
    /// Delay Reporting to have been negotiated for the active stream and the
    /// stream to be configured, open, or streaming; otherwise
    /// [`Error::DelayNotNegotiated`] or [`Error::UnexpectedState`] is returned.
    /// A report is a normal AVDTP transaction, so [`Error::WouldBlock`] means
    /// another signaling command is outstanding and the caller should retry
    /// later.
    ///
    /// Most applications should use [`Self::queue_delay_report`] instead, which
    /// keeps the latest value and schedules and retries the transaction itself.
    pub fn report_delay(&mut self, now: Instant, delay: u16) -> Result<(), Error> {
        self.now = now;
        let result = self.avdtp.report_delay(now, delay);
        match result {
            Ok(()) => {
                self.delay = Some(delay);
                self.pending_delay = Some(delay);
                self.delay_due = None;
            }
            Err(Error::DelayNotNegotiated) => {
                self.delay_unsupported = true;
                self.delay_due = None;
            }
            Err(_) => {}
        }
        result
    }

    /// Requests a delay report of `delay` tenths of a millisecond.
    ///
    /// The latest value is kept for the active stream. The mandatory first
    /// report is sent immediately after the stream is configured, before Open;
    /// a later report is sent only when this value changes. A rejected or
    /// unanswered report marks Delay Reporting unsupported for the stream
    /// instead of tearing it down, and a report that hits a busy signaling
    /// channel is retried.
    pub fn queue_delay_report(&mut self, now: Instant, delay: u16) {
        self.now = now;
        self.delay = Some(delay);
        self.schedule_delay_report(now);
    }

    /// Stops automatic delay reporting and forgets the requested value.
    ///
    /// The mandatory initial report still uses zero if no value is requested.
    pub fn clear_delay_report(&mut self) {
        self.delay = None;
        self.delay_due = None;
    }

    /// Schedules a report when `delay` differs from the last accepted value.
    fn schedule_delay_report(&mut self, now: Instant) {
        if self.delay_unsupported || self.pending_delay.is_some() {
            return;
        }
        let Some(delay) = self.delay else {
            return;
        };
        if !self.delay_report_ready() {
            return;
        }
        if self.last_reported_delay == Some(delay) {
            self.delay_due = None;
        } else {
            self.delay_due = Some(now);
        }
    }

    /// Returns whether the active stream can carry a Delay Report.
    fn delay_report_ready(&self) -> bool {
        self.avdtp.stream().is_some_and(|stream| {
            matches!(
                stream.state,
                StreamState::Configured | StreamState::Open | StreamState::Streaming
            ) && avdtp::signal::find_capability(
                stream.capabilities,
                avdtp::signal::category::DELAY_REPORTING,
            )
            .is_some()
        })
    }

    /// Connects to a peer that provides an Audio Source service.
    pub fn connect(&mut self, now: Instant, addr: BdAddr) -> Result<(), Error> {
        if !matches!(self.state, SinkState::Idle) {
            return Err(Error::UnexpectedState);
        }
        self.now = now;
        self.addr = Some(addr);
        self.connect_requested = true;
        match self.handle {
            Some(handle) => {
                self.connect_requested = false;
                self.begin_discovery(handle)
            }
            None => {
                self.state = SinkState::WaitingForLink;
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
        if !matches!(self.state, SinkState::Idle) {
            return Err(Error::UnexpectedState);
        }
        self.now = now;
        self.handle = Some(handle);
        self.addr = Some(addr);
        self.connect_requested = false;
        self.begin_signaling(handle)
    }

    /// Disconnects the stream and signaling channel.
    pub fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if let Some(handle) = self.handle {
            self.discovery.abort(handle);
        }
        self.avdtp.disconnect()?;
        self.stop_stream();
        self.listening = false;
        self.awaiting_security = false;
        self.state = SinkState::Idle;
        Ok(())
    }

    /// Reads interleaved `i16` samples from the PCM ring.
    ///
    /// Returns the number of samples written. A short read while streaming is
    /// reported as [`A2dpEvent::PcmUnderrun`].
    #[must_use]
    pub fn read_pcm(&mut self, out: &mut [i16]) -> usize {
        let read = out.len().min(self.pcm.len());
        self.pcm.copy_prefix(&mut out[..read]);
        self.pcm.remove_prefix(read);
        if read < out.len() && self.state == SinkState::Streaming {
            let channels = self.codec.map(|codec| codec.channels()).unwrap_or(2).max(1);
            let frames = (out.len() - read) / channels;
            if frames > 0
                && let Some(handle) = self.handle
            {
                self.emit(A2dpEvent::PcmUnderrun { handle, frames });
            }
        }
        read
    }

    /// Returns the number of buffered PCM samples.
    #[must_use]
    pub fn buffered_samples(&self) -> usize {
        self.pcm.len()
    }

    /// Discards up to `samples` interleaved samples without reporting an
    /// underrun.
    ///
    /// Returns the number dropped. This is the counterpart to [`Self::read_pcm`]
    /// for clock-drift correction, where a frame is deliberately thrown away
    /// rather than delivered.
    #[must_use]
    pub fn discard_pcm(&mut self, samples: usize) -> usize {
        let dropped = samples.min(self.pcm.len());
        self.pcm.remove_prefix(dropped);
        dropped
    }

    /// Discards up to `frames` whole PCM frames without reporting an underrun.
    ///
    /// A frame spans every codec channel, so this is the frame-level
    /// counterpart to [`Self::discard_pcm`] and keeps the interleaving intact.
    /// Returns the number of frames dropped.
    #[must_use]
    pub fn discard_frames(&mut self, frames: usize) -> usize {
        let channels = self.codec.map_or(2, |codec| codec.channels()).max(1);
        self.discard_pcm(frames.saturating_mul(channels)) / channels
    }

    /// Returns the next profile deadline.
    pub fn next_deadline(&self) -> Option<Instant> {
        let mut deadline = self.avdtp.next_deadline();
        if self.pending_start {
            // Not `self.now`: that is the last instant the facade saw, which the
            // runner has already passed, so the deadline would be due on every
            // pass while the stream cannot start yet, spinning the runner.
            deadline = bt_core::earliest([deadline, Some(self.now.wrapping_add(START_RETRY))]);
        }
        bt_core::earliest([deadline, self.delay_due])
    }

    /// Expires timers and retries deferred operations.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.now = now;
        if self.pending_start {
            self.try_start();
        }
        self.service_delay();
        self.avdtp.handle_timeout(now);
        self.drain_avdtp();
    }

    /// Sends the latest delay when its report is due.
    fn service_delay(&mut self) {
        let Some(due) = self.delay_due else {
            return;
        };
        if !Instant::reached(self.now, due) {
            return;
        }
        if self.delay_unsupported || self.pending_delay.is_some() {
            self.delay_due = None;
            return;
        }
        let Some(stream) = self.avdtp.stream() else {
            self.delay_due = None;
            return;
        };
        if !matches!(
            stream.state,
            StreamState::Configured | StreamState::Open | StreamState::Streaming
        ) {
            self.delay_due = None;
            return;
        }
        if avdtp::signal::find_capability(
            stream.capabilities,
            avdtp::signal::category::DELAY_REPORTING,
        )
        .is_none()
        {
            self.delay_unsupported = true;
            self.delay_due = None;
            return;
        }
        let delay = self.delay.unwrap_or(0);
        if self.last_reported_delay == Some(delay) {
            self.delay_due = None;
            return;
        }
        match self.avdtp.report_delay(self.now, delay) {
            Ok(()) => {
                self.pending_delay = Some(delay);
                self.delay_due = None;
            }
            Err(Error::WouldBlock) => {
                self.delay_due = Some(self.now.wrapping_add(DELAY_RETRY_INTERVAL));
            }
            Err(Error::DelayNotNegotiated) => {
                self.delay_unsupported = true;
                self.delay_due = None;
            }
            Err(_) => self.delay_due = None,
        }
    }

    /// Opens the stream once the initial Delay Report has been attempted.
    fn try_open(&mut self) {
        if !self.pending_open || self.delay_due.is_some() || self.pending_delay.is_some() {
            return;
        }
        let Some(seid) = self.remote_seid else {
            self.pending_open = false;
            return;
        };
        self.state = SinkState::Opening;
        match self.avdtp.open(self.now, seid) {
            Ok(()) => self.pending_open = false,
            Err(Error::WouldBlock) => {}
            Err(error) => {
                self.pending_open = false;
                self.fail(error);
            }
        }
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
                    self.handle = Some(handle);
                    self.addr = Some(addr);
                    self.emit(A2dpEvent::Connected { handle, addr });
                    if self.connect_requested {
                        self.connect_requested = false;
                        self.begin_discovery(handle)?;
                    } else if self.listening {
                        self.state = SinkState::Listening;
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
                LinkEvent::SecurityState { state, .. } => {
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
                LinkEvent::SecurityRequired { .. } => {}
            }
        }

        if self.is_sdp_input(event) {
            match self.discovery.handle_input(event) {
                Ok(Some(info)) => {
                    let _ = info;
                    if let Some(handle) = self.handle {
                        self.begin_signaling(handle)?;
                    }
                }
                Ok(None) => {}
                Err(error) => {
                    return Err(error);
                }
            }
            return Ok(());
        }

        let media = matches!(
            event.l2cap(),
            Some(L2capEvent::Data { cid, .. }) if Some(cid) == self.avdtp.media_cid()
        );

        // Media payloads are decoded directly from the borrowed event, so only
        // validate them here instead of letting AVDTP retain a copy.
        let result = match event.l2cap() {
            Some(L2capEvent::Data { cid, data, .. }) if media => {
                self.avdtp.validate_media_data(now, cid, data)
            }
            _ => self.avdtp.handle_core_event(now, event),
        };
        self.drain_avdtp();
        result?;

        if let Some(L2capEvent::Data { data, .. }) = event.l2cap()
            && media
            && self.state == SinkState::Streaming
        {
            self.receive_media(data);
        }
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
        self.state = SinkState::Discovering;
        self.discovery.start(handle)
    }

    fn begin_signaling(&mut self, handle: ConnHandle) -> Result<(), Error> {
        self.state = SinkState::Connecting;
        match self.avdtp.connect_signaling(self.now, handle) {
            Ok(initiated) => {
                // A source that opened the signaling channel itself is the
                // initiator; a sink only answers its commands.
                self.initiated = initiated;
                Ok(())
            }
            Err(Error::InsufficientSecurity) => {
                self.awaiting_security = true;
                self.state = SinkState::WaitingForSecurity;
                self.drain_avdtp();
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    fn drain_avdtp(&mut self) {
        while let Some(event) = self.avdtp.poll_event() {
            self.handle_avdtp_event(event);
        }
        self.try_open();
    }

    fn handle_avdtp_event(&mut self, event: avdtp::Event) {
        match event {
            avdtp::Event::SignalingConnected { .. } => {
                if self.initiated {
                    self.state = SinkState::FindingEndpoint;
                    if let Err(error) = self.avdtp.discover(self.now) {
                        self.fail(error);
                    }
                } else if self.listening {
                    self.state = SinkState::Listening;
                }
            }
            avdtp::Event::DiscoveryComplete { .. } => {
                self.tried_seps = 0;
                if let Err(error) = self.try_next_source_sep() {
                    self.fail(error);
                }
            }
            avdtp::Event::CapabilitiesReceived { seid } => {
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
                    if let Err(error) = self.try_next_source_sep() {
                        self.fail(error);
                    }
                }
            }
            avdtp::Event::Configured { .. } => {
                // This event also arrives after a peer-initiated Reconfigure, so
                // always adopt the current stream configuration instead of only
                // doing it on the first negotiation.
                let previous = self.codec;
                if let Err(error) = self.adopt_configuration() {
                    self.fail(error);
                    return;
                }
                if self.codec != previous {
                    // Re-baseline RTP ordering and drop PCM decoded with the old
                    // configuration.
                    self.reset_reception();
                }
                let Some(codec) = self.codec else {
                    self.fail(Error::UnexpectedState);
                    return;
                };
                if let Some(handle) = self.handle {
                    self.emit(A2dpEvent::Configured { handle, codec });
                }
                // §8.19.1: the first Delay Report is sent immediately after
                // configuration and before Open.
                self.service_delay();
                let initiator = self
                    .avdtp
                    .stream()
                    .map(|stream| stream.initiator)
                    .unwrap_or(false);
                if initiator && self.remote_seid.is_some() {
                    self.pending_open = true;
                    self.state = SinkState::Opening;
                }
            }
            avdtp::Event::Opened { .. } | avdtp::Event::MediaConnected { .. } => {
                let initiator = self
                    .avdtp
                    .stream()
                    .map(|stream| stream.initiator)
                    .unwrap_or(false);
                if initiator {
                    self.try_start();
                }
            }
            avdtp::Event::Started { .. } => {
                self.state = SinkState::Streaming;
                self.reset_reception();
                self.decoder = Some(Decoder::new());
                self.schedule_delay_report(self.now);
                self.service_delay();
                info!("a2dp", "sink streaming", |line| {
                    if let Some(handle) = self.handle {
                        line.u16("handle", handle.raw());
                    }
                });
                if let Some(handle) = self.handle {
                    self.emit(A2dpEvent::Streaming { handle });
                }
            }
            avdtp::Event::Suspended { .. } => {
                self.state = SinkState::Suspended;
                info!("a2dp", "sink suspended");
                if let Some(handle) = self.handle {
                    self.emit(A2dpEvent::Suspended { handle });
                }
            }
            avdtp::Event::DelayReported { .. } => {
                // The sink is always the INT for Delay Reporting (A2DP
                // §5.1.1.2); the session rejects an inbound report addressed to
                // a sink SEP, so it is never surfaced here.
            }
            avdtp::Event::DelayReportAccepted { delay } => {
                self.pending_delay = None;
                self.last_reported_delay = Some(delay);
                self.delay_unsupported = false;
                if let Some(handle) = self.handle {
                    self.emit(A2dpEvent::DelayReportAccepted { handle, delay });
                }
                self.schedule_delay_report(self.now);
            }
            avdtp::Event::Closed { .. } | avdtp::Event::Aborted { .. } => {
                info!("a2dp", "sink stream stopped");
                self.stop_stream();
                self.state = self.resting_state();
            }
            avdtp::Event::SignalingClosed { .. } => {
                info!("a2dp", "signaling closed");
                self.stop_stream();
                self.state = self.resting_state();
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
                // Get Capabilities omits non-basic categories. Remember that
                // this response may omit Delay Reporting (A2DP-SNK-023).
                self.capabilities_fallback = true;
                if let Err(error) = self.avdtp.get_capabilities(self.now, seid) {
                    self.fail(error);
                }
            }
            avdtp::Event::Rejected {
                signal: avdtp::SignalId::SetConfiguration,
                error,
                detail,
            } => {
                if self.attempted_delay_reporting
                    && delay_reporting_rejection(error, detail)
                    && self.retry_configuration_without_delay()
                {
                    return;
                }
                self.fail(Error::Rejected(error));
            }
            avdtp::Event::Rejected {
                signal: avdtp::SignalId::DelayReporting,
                error: _,
                detail: _,
            } => {
                self.mark_delay_unsupported();
            }
            avdtp::Event::Rejected {
                signal: _,
                error,
                detail: _,
            } => {
                self.fail(Error::Rejected(error));
            }
            avdtp::Event::Timeout {
                signal: avdtp::SignalId::DelayReporting,
            } => {
                self.mark_delay_unsupported();
            }
            avdtp::Event::Timeout { .. } => self.fail(Error::Timeout),
            avdtp::Event::ProtocolError { error } => self.fail(Error::Malformed(error)),
            avdtp::Event::Disconnected { handle, reason } => {
                self.reset_link();
                self.emit(A2dpEvent::Disconnected { handle, reason });
            }
            _ => {}
        }
    }

    /// Probes the next untried remote source endpoint.
    ///
    /// A peer may expose several source endpoints of the same media type, and
    /// only some of them may advertise SBC. Walk the candidates until one
    /// carries an SBC media codec rather than failing on the first incompatible
    /// endpoint.
    fn try_next_source_sep(&mut self) -> Result<(), Error> {
        let Some(seid) = self
            .avdtp
            .remote_seps()
            .iter()
            .find(|sep| {
                sep.tsep == SepType::Source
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
        self.capabilities_fallback = false;
        self.attempted_delay_reporting = false;
        self.state = SinkState::Negotiating;
        // GetCapabilities omits non-basic categories such as Delay Reporting.
        // Ask for the complete list; older peers that reject GetAllCapabilities
        // fall back to GetCapabilities below.
        self.avdtp.get_all_capabilities(self.now, seid)
    }

    const fn sep_tried(&self, seid: u8) -> bool {
        self.tried_seps & (1u64 << seid) != 0
    }

    fn negotiate(&mut self, seid: u8) {
        let result = (|| -> Result<(), Error> {
            let remote = self.avdtp.remote_sep(seid).ok_or(Error::NotFound)?;
            let capability = crate::sdp::sbc_capability(remote.capabilities())?;
            let remote_capabilities = bt_classic_sbc::Capabilities::decode(capability)?;
            let common = self
                .config
                .local_capabilities
                .intersect(&remote_capabilities)?;
            let config = common.select(&self.config.preferences)?;
            let delay_reporting = remote
                .contains_category(crate::avdtp::signal::category::DELAY_REPORTING)
                || self.capabilities_fallback;
            let mut capabilities = [0u8; MAX_SBC_CAPABILITIES_LEN];
            let len = encode_sbc_capabilities(
                &bt_classic_sbc::Capabilities::from_config(config),
                delay_reporting,
                &mut capabilities,
            )?;
            self.avdtp
                .set_configuration(self.now, seid, self.local_seid, &capabilities[..len])?;
            self.attempted_delay_reporting = delay_reporting;
            self.codec = Some(CodecConfig::sbc(config));
            self.decoder = Some(Decoder::new());
            self.state = SinkState::Negotiating;
            Ok(())
        })();
        if let Err(error) = result {
            self.fail(error);
        }
    }

    fn adopt_configuration(&mut self) -> Result<(), Error> {
        let stream = self.avdtp.stream().ok_or(Error::UnexpectedState)?;
        let config = crate::profile::resolve_sbc_configuration(
            &self.config.local_capabilities,
            stream.capabilities,
            self.config.preferences.bitpool,
        )?;
        self.codec = Some(CodecConfig::sbc(config));
        self.decoder = Some(Decoder::new());
        // A new configuration may or may not negotiate Delay Reporting; reset
        // the reporting state and require the mandatory first report.
        let negotiated = avdtp::signal::find_capability(
            stream.capabilities,
            avdtp::signal::category::DELAY_REPORTING,
        )
        .is_some();
        self.delay_unsupported = !negotiated;
        self.pending_delay = None;
        self.last_reported_delay = None;
        self.delay_due = if negotiated { Some(self.now) } else { None };
        self.capabilities_fallback = false;
        self.attempted_delay_reporting = false;
        Ok(())
    }

    /// Marks Delay Reporting unsupported for the current stream without
    /// tearing it down.
    fn mark_delay_unsupported(&mut self) {
        warn!("a2dp", "delay reporting unsupported for stream");
        self.delay_unsupported = true;
        self.delay_due = None;
        self.pending_delay = None;
    }

    /// Retries the pending configuration without Delay Reporting after the
    /// peer rejected the capability.
    fn retry_configuration_without_delay(&mut self) -> bool {
        self.attempted_delay_reporting = false;
        let Some(seid) = self.remote_seid else {
            return false;
        };
        let Some(codec) = self.codec else {
            return false;
        };
        let mut capabilities = [0u8; MAX_SBC_CAPABILITIES_LEN];
        let Ok(len) = encode_sbc_capabilities(
            &bt_classic_sbc::Capabilities::from_config(codec.sbc),
            false,
            &mut capabilities,
        ) else {
            return false;
        };
        match self
            .avdtp
            .set_configuration(self.now, seid, self.local_seid, &capabilities[..len])
        {
            Ok(()) => {
                self.state = SinkState::Negotiating;
                true
            }
            Err(_) => false,
        }
    }

    fn try_start(&mut self) {
        if self.pending_start {
            self.pending_start = false;
        }
        if self.state == SinkState::Streaming {
            return;
        }
        if self.avdtp.media_cid().is_none() {
            self.pending_start = true;
            return;
        }
        let Some(seid) = self.remote_seid else {
            return;
        };
        match self.avdtp.start(self.now, seid) {
            Ok(()) => {}
            Err(Error::WouldBlock) => self.pending_start = true,
            Err(error) => self.fail(error),
        }
    }

    fn receive_media(&mut self, data: &[u8]) {
        let packet = match rtp::Packet::parse(data) {
            Ok(packet) => packet,
            Err(_) => {
                warn!("rtp", "header rejected", text("packet dropped"));
                self.stats.malformed = self.stats.malformed.saturating_add(1);
                return;
            }
        };
        if packet.header.payload_type != self.config.payload_type {
            warn!("rtp", "unexpected payload type", text("packet dropped"));
            self.stats.malformed = self.stats.malformed.saturating_add(1);
            return;
        }
        let payload = match rtp::MediaPayload::parse(packet.payload) {
            Ok(payload) => payload,
            Err(_) => {
                warn!("rtp", "payload rejected", text("packet dropped"));
                self.stats.malformed = self.stats.malformed.saturating_add(1);
                return;
            }
        };

        if let Some(ssrc) = self.ssrc {
            if ssrc != packet.header.ssrc {
                self.reset_reception();
                self.ssrc = Some(packet.header.ssrc);
            }
        } else {
            self.ssrc = Some(packet.header.ssrc);
        }

        let Some(codec) = self.codec else {
            return;
        };
        let (accepted, lost, reordered) = self.classify(
            &packet.header,
            payload.frame_count,
            codec.sbc.pcm_frames() as u32,
        );
        if !accepted {
            self.stats.late = self.stats.late.saturating_add(1);
            return;
        }
        if reordered {
            self.stats.reordered = self.stats.reordered.saturating_add(1);
        }

        let Some(decoder) = self.decoder.as_mut() else {
            return;
        };

        let mut remaining = payload.data;
        let mut dropped = 0usize;
        for _ in 0..payload.frame_count {
            let frame_len = match Decoder::frame_len(remaining) {
                Ok(len) if len <= remaining.len() => len,
                _ => {
                    self.stats.malformed = self.stats.malformed.saturating_add(1);
                    return;
                }
            };
            match decoder.decode(&remaining[..frame_len], &mut self.scratch) {
                Ok(info) if same_stream_config(info.config, codec.sbc) => {}
                Ok(_) => {
                    self.stats.malformed = self.stats.malformed.saturating_add(1);
                    return;
                }
                Err(_) => {
                    self.stats.malformed = self.stats.malformed.saturating_add(1);
                    return;
                }
            }
            let samples = codec.pcm_samples();
            if self.pcm.len() + samples > self.pcm.capacity() {
                dropped += samples / codec.channels().max(1);
            } else {
                let _ = self.pcm.push_slice(&self.scratch[..samples]);
            }
            remaining = &remaining[frame_len..];
        }

        if !remaining.is_empty() {
            self.stats.malformed = self.stats.malformed.saturating_add(1);
            return;
        }

        self.stats.received = self.stats.received.saturating_add(1);
        self.stats.lost = self.stats.lost.saturating_add(u32::from(lost));
        if lost > 0
            && let Some(handle) = self.handle
        {
            self.emit(A2dpEvent::RtpLoss { handle, lost });
        }
        if dropped > 0 {
            self.stats.overruns = self.stats.overruns.saturating_add(dropped as u32);
            if let Some(handle) = self.handle {
                self.emit(A2dpEvent::PcmOverrun {
                    handle,
                    frames: dropped,
                });
            }
        }
    }

    /// Validates sequence and timestamp ordering.
    ///
    /// Returns `(accepted, lost_frames, reordered)`.
    fn classify(
        &mut self,
        header: &rtp::Header,
        frame_count: u8,
        samples_per_frame: u32,
    ) -> (bool, u16, bool) {
        let samples_per_frame = samples_per_frame.max(1);
        let span = u32::from(frame_count) * samples_per_frame;

        if !self.have_sequence {
            self.have_sequence = true;
            self.last_sequence = header.sequence;
            self.seen = 1;
            self.have_timestamp = true;
            self.highest_timestamp = header.timestamp.wrapping_add(span);
            return (true, 0, false);
        }

        let ahead = header.sequence.wrapping_sub(self.last_sequence);
        let (accepted, mut lost, reordered) = if ahead == 0 {
            (false, 0, false) // duplicate of the newest packet
        } else if ahead < 0x8000 {
            // A forward jump. Missing sequence numbers are lost frames.
            let lost = ahead.saturating_sub(1);
            (true, lost, false)
        } else {
            let back = self.last_sequence.wrapping_sub(header.sequence);
            if back < 32 && (self.seen >> back) & 1 != 0 {
                (false, 0, false) // duplicate
            } else if back < 0x8000 {
                (true, 0, true) // reordered
            } else {
                (false, 0, false)
            }
        };

        if !accepted {
            return (false, 0, false);
        }

        let delta = header.timestamp.wrapping_sub(self.highest_timestamp) as i32;
        if delta < 0 && delta.unsigned_abs() > self.config.jitter_target {
            return (false, 0, false);
        }
        if !reordered && delta > 0 {
            let timestamp_lost = (delta as u32 / samples_per_frame)
                .saturating_sub(1)
                .min(u32::from(u16::MAX)) as u16;
            lost = lost.max(timestamp_lost);
        }

        let back = self.last_sequence.wrapping_sub(header.sequence);
        if reordered {
            if back >= 32 {
                return (false, 0, false);
            }
            self.seen |= 1 << back;
        } else {
            self.seen = if ahead >= 32 {
                1
            } else {
                (self.seen << ahead) | 1
            };
            self.last_sequence = header.sequence;
            if delta >= 0 {
                self.highest_timestamp = header.timestamp.wrapping_add(span);
            }
        }

        (true, lost, reordered)
    }

    fn reset_reception(&mut self) {
        self.last_sequence = 0;
        self.seen = 0;
        self.highest_timestamp = 0;
        self.have_sequence = false;
        self.have_timestamp = false;
        self.ssrc = None;
        self.pcm.clear();
    }

    fn stop_stream(&mut self) {
        self.codec = None;
        self.decoder = None;
        self.remote_seid = None;
        self.tried_seps = 0;
        self.pending_start = false;
        self.reset_reception();
        self.delay = None;
        self.delay_due = None;
        self.pending_delay = None;
        self.last_reported_delay = None;
        self.delay_unsupported = false;
        self.pending_open = false;
        self.capabilities_fallback = false;
        self.attempted_delay_reporting = false;
    }

    fn reset_link(&mut self) {
        self.stop_stream();
        self.discovery.reset();
        self.handle = None;
        self.addr = None;
        self.connect_requested = false;
        self.initiated = false;
        self.awaiting_security = false;
        self.state = self.resting_state();
    }

    /// Returns the state the sink rests in when no stream is active.
    ///
    /// A listening sink goes back to waiting for an inbound AVDTP channel,
    /// with or without a current ACL link; otherwise it is idle. This is the
    /// recoverable state reached after a stream stops or a setup fails.
    fn resting_state(&self) -> SinkState {
        if self.listening {
            if self.handle.is_some() {
                SinkState::Listening
            } else {
                SinkState::WaitingForLink
            }
        } else {
            SinkState::Idle
        }
    }

    fn fail(&mut self, error: Error) {
        warn!("a2dp", "sink error");
        self.emit(A2dpEvent::Error(error));
        // A failed setup can leave the sink between states with a half-open
        // session. Release it so the application can listen or connect again
        // instead of being stranded outside `Idle`/`Listening`.
        self.recover();
    }

    /// Returns the sink to a state that can accept a new setup.
    fn recover(&mut self) {
        self.stop_stream();
        self.pending_start = false;
        self.initiated = false;
        self.connect_requested = false;
        self.awaiting_security = false;
        let _ = self.avdtp.disconnect();
        self.state = self.resting_state();
    }

    fn emit(&mut self, event: A2dpEvent) {
        if self.events.push_back(event).is_err() {
            warn!("a2dp", "event queue full", text("event dropped"));
            self.events_dropped = self.events_dropped.saturating_add(1);
        }
    }
}

impl bt_classic_core::ActionSource for A2dpSink<'_> {
    type Action<'a>
        = L2capAction<'a>
    where
        Self: 'a;

    fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        A2dpSink::poll_action(self)
    }
}

impl Registrar for A2dpSink<'_> {
    fn register<S: HostOps>(&self, stack: &mut S, owner: OwnerId) -> Result<(), Error> {
        self.register_psms(stack, owner).map_err(Error::Core)
    }
}

impl Timeline for A2dpSink<'_> {
    fn handle_timeout(&mut self, now: Instant) {
        A2dpSink::handle_timeout(self, now);
    }

    fn next_deadline(&self) -> Option<Instant> {
        A2dpSink::next_deadline(self)
    }
}

impl bt_classic_core::Listening for A2dpSink<'_> {
    fn listen(&mut self, now: Instant) -> Result<(), Error> {
        A2dpSink::listen(self, now)
    }

    fn is_listening(&self) -> bool {
        self.listening
    }
}

impl<'a> CoreEventHandler for A2dpSink<'a> {
    type Error = Error;

    fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Self::Error> {
        A2dpSink::handle_core_event(self, now, event)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::AVDTP_PSM;
    use bt_classic_core::{SecurityRequirements, SecurityState};
    use std::{vec, vec::Vec};

    fn sbc_config() -> bt_classic_sbc::Config {
        bt_classic_sbc::Config {
            frequency: bt_classic_sbc::SamplingFrequency::Hz44100,
            channel_mode: bt_classic_sbc::ChannelMode::JointStereo,
            blocks: bt_classic_sbc::Blocks::Sixteen,
            subbands: bt_classic_sbc::Subbands::Eight,
            allocation: bt_classic_sbc::AllocationMethod::Loudness,
            bitpool: 53,
        }
    }

    fn frame() -> Vec<u8> {
        let config = sbc_config();
        let mut encoder = bt_classic_sbc::Encoder::new(config).unwrap();
        let pcm = [0i16; 256];
        let mut frame = [0u8; bt_classic_sbc::MAX_FRAME_LEN];
        let len = encoder.encode(&pcm, &mut frame).unwrap();
        frame[..len].to_vec()
    }

    fn packet(sequence: u16, timestamp: u32, frame: &[u8]) -> Vec<u8> {
        let header = rtp::Header::new(sequence, timestamp, 0x1234_5678);
        let mut packet = vec![0u8; rtp::HEADER_LEN];
        header.encode(&mut packet).unwrap();
        packet.push(1);
        packet.extend_from_slice(frame);
        packet
    }

    fn sink_with<const N: usize>(config: SinkConfig) -> A2dpSink<'static> {
        let storage = std::boxed::Box::leak(std::boxed::Box::new([0i16; N]));
        A2dpSink::new(config, PcmRing::new(storage)).unwrap()
    }

    fn ready_sink<const N: usize>() -> A2dpSink<'static> {
        let config = sbc_config();
        let mut sink = sink_with::<N>(SinkConfig::default());
        sink.handle = ConnHandle::new(1);
        sink.state = SinkState::Streaming;
        sink.codec = Some(CodecConfig::sbc(config));
        sink.decoder = Some(Decoder::new());
        sink
    }

    fn header(sequence: u16, timestamp: u32) -> rtp::Header {
        rtp::Header::new(sequence, timestamp, 0x1234_5678)
    }

    fn narrow_config() -> bt_classic_sbc::Config {
        bt_classic_sbc::Config {
            frequency: bt_classic_sbc::SamplingFrequency::Hz44100,
            channel_mode: bt_classic_sbc::ChannelMode::JointStereo,
            blocks: bt_classic_sbc::Blocks::Sixteen,
            subbands: bt_classic_sbc::Subbands::Four,
            allocation: bt_classic_sbc::AllocationMethod::Loudness,
            bitpool: 41,
        }
    }

    /// An FFmpeg-generated frame used by the Bumble interoperability peer.
    const BUMBLE_FRAME: &[u8] = &[
        0x9c, 0xbc, 0x29, 0x98, 0xec, 0x65, 0x90, 0x00, 0x97, 0xff, 0x7e, 0xfb, 0xfb, 0xfc, 0x01,
        0x3e, 0x81, 0xfd, 0xfe, 0x02, 0xdd, 0x3c, 0xfa, 0xfb, 0x06, 0x93, 0x19, 0x79, 0x79, 0x8a,
        0x52, 0xe8, 0xb2, 0x32, 0x52, 0x4a, 0xee, 0xce, 0x4e, 0x6f, 0x29, 0xfb, 0xe5, 0x65, 0x79,
        0xf4, 0xfe, 0x22, 0x32, 0x3d, 0xf1, 0x7a, 0xf9, 0x39, 0x3f, 0x53, 0xbf, 0x7c, 0xd8, 0xdb,
        0xc6, 0x9f, 0xbe, 0x9c, 0x9d, 0xe9, 0x6f, 0xdf, 0x6c, 0x6c, 0xf4, 0x17, 0xef, 0xc5, 0xc5,
        0xf8, 0x33, 0xf7, 0xe9, 0xa9, 0xba, 0x99, 0xf3, 0xf6, 0xd6, 0xdc, 0x5c, 0xf9, 0xfb, 0x7b,
        0x70,
    ];

    #[test]
    fn bumble_narrowband_frame_is_decoded() {
        let config = narrow_config();
        let parsed = Decoder::parse_config(BUMBLE_FRAME).expect("Bumble frame header parses");
        assert_eq!(parsed, config, "Bumble frame header configuration");
        assert_eq!(
            parsed.frame_len(),
            BUMBLE_FRAME.len(),
            "Bumble frame length"
        );
        let mut decoder = Decoder::new();
        let mut pcm = [0i16; 2048];
        let decoded = decoder
            .decode(BUMBLE_FRAME, &mut pcm)
            .expect("Bumble SBC frame decodes");
        assert_eq!(decoded.config, config);

        let mut sink = sink_with::<2048>(SinkConfig {
            local_capabilities: bt_classic_sbc::Capabilities::from_config(config),
            ..SinkConfig::default()
        });
        sink.handle = ConnHandle::new(1);
        sink.state = SinkState::Streaming;
        sink.codec = Some(CodecConfig::sbc(config));
        sink.decoder = Some(Decoder::new());

        sink.receive_media(&packet(0, 0, BUMBLE_FRAME));
        assert_eq!(sink.stats().malformed, 0, "Bumble's SBC frame must decode");
        assert_eq!(sink.stats().received, 1);
        assert!(sink.buffered_samples() > 0);
    }

    #[test]
    fn frame_bitpool_may_differ_from_the_negotiated_value() {
        // A peer that keeps a fixed bit rate can emit a different bitpool from
        // the one selected during configuration. The frame header remains
        // authoritative for decoding.
        let negotiated = sbc_config();
        let actual = bt_classic_sbc::Config {
            bitpool: 32,
            ..negotiated
        };
        let mut encoder = bt_classic_sbc::Encoder::new(actual).unwrap();
        let pcm = [0i16; 256];
        let mut bytes = [0u8; bt_classic_sbc::MAX_FRAME_LEN];
        let len = encoder.encode(&pcm, &mut bytes).unwrap();

        let mut sink = ready_sink::<8192>();
        sink.receive_media(&packet(0, 0, &bytes[..len]));
        assert_eq!(sink.stats().malformed, 0);
        assert_eq!(sink.stats().received, 1);
        assert_eq!(sink.buffered_samples(), 256);
    }

    #[test]
    fn configuration_validation() {
        assert!(SinkConfig::default().validate().is_ok());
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
                SinkConfig {
                    avdtp,
                    ..SinkConfig::default()
                }
                .validate()
                .is_err(),
                "A2DP MTUs below 335 bytes must be rejected"
            );
        }
        assert!(
            SinkConfig {
                payload_type: 0x80,
                ..SinkConfig::default()
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn sequence_window_detects_duplicates_and_reordering() {
        let mut sink = sink_with::<16>(SinkConfig::default());
        assert_eq!(sink.classify(&header(10, 0), 1, 128), (true, 0, false));
        assert_eq!(sink.classify(&header(11, 128), 1, 128), (true, 0, false));
        assert_eq!(sink.classify(&header(11, 128), 1, 128), (false, 0, false));
        assert_eq!(sink.classify(&header(10, 0), 1, 128), (false, 0, false));
        assert_eq!(sink.classify(&header(9, 0), 1, 128), (true, 0, true));
        assert_eq!(sink.classify(&header(13, 384), 1, 128), (true, 1, false));
    }

    #[test]
    fn late_packets_outside_the_jitter_window_are_dropped() {
        let mut sink = sink_with::<16>(SinkConfig::default());
        assert_eq!(sink.classify(&header(100, 0), 1, 128), (true, 0, false));
        assert_eq!(
            sink.classify(
                &header(99, 0u32.wrapping_sub(DEFAULT_JITTER_TARGET + 128)),
                1,
                128
            ),
            (false, 0, false),
            "a timestamp far behind the window is dropped"
        );
        assert_eq!(sink.classify(&header(101, 128), 1, 128), (true, 0, false));
    }

    #[test]
    fn sequence_and_timestamp_wrap_are_accepted() {
        let mut sink = sink_with::<16>(SinkConfig::default());
        assert_eq!(
            sink.classify(&header(65534, u32::MAX - 128), 1, 128),
            (true, 0, false)
        );
        assert_eq!(
            sink.classify(&header(65535, u32::MAX), 1, 128),
            (true, 0, false)
        );
        assert_eq!(sink.classify(&header(0, 0), 1, 128), (true, 0, false));
        assert_eq!(sink.classify(&header(1, 128), 1, 128), (true, 0, false));
    }

    #[test]
    fn forward_gap_reports_loss() {
        let mut sink = sink_with::<16>(SinkConfig::default());
        assert_eq!(sink.classify(&header(1, 0), 1, 128), (true, 0, false));
        assert_eq!(sink.classify(&header(5, 512), 1, 128), (true, 3, false));
    }

    #[test]
    fn reordered_packets_inside_the_window_are_accepted_once() {
        let mut sink = sink_with::<16>(SinkConfig::default());
        assert_eq!(sink.classify(&header(10, 0), 1, 128), (true, 0, false));
        assert_eq!(sink.classify(&header(12, 256), 1, 128), (true, 1, false));
        // Sequence 11 was skipped by the forward jump, so it is not marked as
        // seen and may still arrive as a reordered packet.
        assert_eq!(sink.classify(&header(11, 128), 1, 128), (true, 0, true));
        assert_eq!(sink.classify(&header(11, 128), 1, 128), (false, 0, false));

        let mut narrow = sink_with::<16>(SinkConfig::default());
        assert_eq!(narrow.classify(&header(1, 0), 1, 64), (true, 0, false));
        assert_eq!(narrow.classify(&header(2, 64), 1, 64), (true, 0, false));
        assert_eq!(narrow.classify(&header(4, 192), 1, 64), (true, 1, false));
    }

    #[test]
    fn security_requirement_is_retried_after_the_link_is_secured() {
        let config = SinkConfig {
            avdtp: SessionConfig {
                security: SecurityRequirements::authenticated(),
                ..SessionConfig::default()
            },
            ..SinkConfig::default()
        };
        let mut sink = sink_with::<16>(config);
        let handle = ConnHandle::new(1).unwrap();
        sink.connect_direct(Instant::ZERO, handle, BdAddr::NULL)
            .unwrap();
        assert_eq!(sink.state(), SinkState::WaitingForSecurity);
        assert!(matches!(
            sink.poll_event(),
            Some(A2dpEvent::SecurityRequired { .. })
        ));
        assert!(sink.poll_action().is_none());

        sink.handle_core_event(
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
            sink.poll_action(),
            Some(L2capAction::Connect { psm: AVDTP_PSM, .. })
        ));
    }

    #[test]
    fn receive_media_decodes_and_reports_loss_duplicates_and_overrun() {
        let frame = frame();
        let mut sink = ready_sink::<8192>();

        sink.receive_media(&packet(1, 0, &frame));
        assert_eq!(sink.stats().received, 1);
        assert_eq!(sink.buffered_samples(), 256);

        sink.receive_media(&packet(3, 256, &frame));
        assert_eq!(sink.stats().received, 2);
        assert_eq!(sink.stats().lost, 1);
        let mut events = Vec::new();
        while let Some(event) = sink.poll_event() {
            events.push(event);
        }
        assert!(
            events
                .iter()
                .any(|event| matches!(event, A2dpEvent::RtpLoss { lost: 1, .. }))
        );

        sink.receive_media(&packet(3, 256, &frame));
        assert_eq!(sink.stats().late, 1);
        assert_eq!(sink.stats().received, 2);

        sink.receive_media(&[]);
        assert_eq!(sink.stats().malformed, 1);

        let mut small = ready_sink::<16>();
        small.receive_media(&packet(1, 0, &frame));
        assert_eq!(small.buffered_samples(), 0);
        assert_eq!(small.stats().overruns, 128);
        assert!(matches!(
            small.poll_event(),
            Some(A2dpEvent::PcmOverrun { frames: 128, .. })
        ));
    }

    #[test]
    fn receive_media_counts_reordered_packets() {
        let frame = frame();
        let mut sink = ready_sink::<8192>();

        sink.receive_media(&packet(1, 0, &frame));
        sink.receive_media(&packet(3, 256, &frame));
        sink.receive_media(&packet(2, 128, &frame));

        assert_eq!(sink.stats().received, 3);
        assert_eq!(sink.stats().reordered, 1);
        assert_eq!(sink.stats().late, 0);
    }

    #[test]
    fn read_pcm_reports_underrun_while_streaming() {
        let mut sink = ready_sink::<16>();
        let mut out = [0i16; 16];

        assert_eq!(sink.read_pcm(&mut out), 0);
        assert!(matches!(
            sink.poll_event(),
            Some(A2dpEvent::PcmUnderrun { frames: 8, .. })
        ));
    }

    #[test]
    fn read_pcm_removes_exactly_what_it_copied() {
        let frame = frame();
        let mut sink = ready_sink::<8192>();
        sink.receive_media(&packet(0, 0, &frame));
        let buffered = sink.buffered_samples();
        assert!(buffered > 4);

        let mut out = [0i16; 256];
        let mut read = 0;
        while read < buffered {
            let chunk = (buffered - read).min(3);
            assert_eq!(sink.read_pcm(&mut out[read..read + chunk]), chunk);
            read += chunk;
        }
        assert_eq!(sink.buffered_samples(), 0);
        assert_eq!(sink.read_pcm(&mut out[..1]), 0);
    }

    #[test]
    fn report_delay_without_a_stream_is_rejected() {
        let mut sink = sink_with::<16>(SinkConfig::default());
        assert_eq!(
            sink.report_delay(Instant::ZERO, 10),
            Err(Error::UnexpectedState)
        );
    }

    #[test]
    fn discard_pcm_drops_frames_without_underrun() {
        let frame = frame();
        let mut sink = ready_sink::<8192>();
        sink.receive_media(&packet(0, 0, &frame));
        let before = sink.buffered_samples();
        assert!(before >= 2);

        assert_eq!(sink.discard_pcm(2), 2);
        assert_eq!(sink.buffered_samples(), before - 2);
        while let Some(event) = sink.poll_event() {
            assert!(
                !matches!(event, A2dpEvent::PcmUnderrun { .. }),
                "discarding is not an underrun"
            );
        }
    }

    #[test]
    fn buffered_frames_uses_the_codec_channel_count() {
        let frame = frame();
        let mut sink = ready_sink::<8192>();
        sink.receive_media(&packet(0, 0, &frame));
        assert_eq!(sink.codec.map(|codec| codec.channels()), Some(2));
        assert_eq!(sink.buffered_frames(), sink.buffered_samples() / 2);
    }

    #[test]
    fn a_pending_start_retries_on_a_bounded_deadline() {
        let mut sink = sink_with::<64>(SinkConfig::default());
        sink.now = Instant::from_micros(1_000);
        sink.pending_start = true;
        assert_eq!(
            sink.next_deadline(),
            Some(Instant::from_micros(1_000 + 5_000))
        );
    }

    #[test]
    fn queue_delay_report_before_a_stream_is_kept_until_configured() {
        let mut sink = ready_sink::<1024>();
        assert!(!sink.is_listening());

        sink.queue_delay_report(Instant::ZERO, 42);
        // No configured stream exists yet, so the value is retained but no
        // report deadline is armed.
        assert_eq!(sink.delay, Some(42));
        assert_eq!(sink.next_deadline(), None);

        sink.clear_delay_report();
        assert_eq!(sink.delay, None);
        assert_eq!(sink.next_deadline(), None);
    }

    #[test]
    fn listen_state_is_visible() {
        let mut sink = sink_with::<64>(SinkConfig::default());
        assert!(!sink.is_listening());
        sink.listen(Instant::ZERO).unwrap();
        assert!(sink.is_listening());
    }

    #[test]
    fn discard_frames_drops_whole_frames() {
        let frame = frame();
        let mut sink = ready_sink::<8192>();
        sink.receive_media(&packet(0, 0, &frame));
        let before = sink.buffered_frames();
        assert!(before > 0);

        assert_eq!(sink.discard_frames(1), 1);
        assert_eq!(sink.buffered_frames(), before - 1);
    }

    #[test]
    fn a_failure_returns_an_idle_sink_to_idle() {
        let mut sink = sink_with::<16>(SinkConfig::default());
        let handle = ConnHandle::new(1).unwrap();
        // Simulate a setup that failed partway through discovery.
        sink.handle = Some(handle);
        sink.state = SinkState::FindingEndpoint;
        sink.fail(Error::Timeout);

        assert_eq!(sink.state(), SinkState::Idle);
        assert!(matches!(sink.poll_event(), Some(A2dpEvent::Error(_))));
        // The sink can start a fresh setup instead of being stranded.
        sink.connect_direct(Instant::ZERO, handle, BdAddr::NULL)
            .unwrap();
    }

    #[test]
    fn a_failure_keeps_a_listening_sink_ready() {
        let mut sink = sink_with::<16>(SinkConfig::default());
        sink.listen(Instant::ZERO).unwrap();
        sink.state = SinkState::Negotiating;
        sink.fail(Error::Timeout);

        assert!(sink.is_listening());
        // No ACL link, so the sink is waiting for the next one.
        assert_eq!(sink.state(), SinkState::WaitingForLink);
    }

    fn inbound_signaling(sink: &mut A2dpSink<'static>) -> (ConnHandle, ChannelId) {
        let handle = ConnHandle::new(1).unwrap();
        let signaling = ChannelId::new(0x40).unwrap();
        sink.listen(Instant::ZERO).unwrap();
        sink.handle_core_event(
            Instant::ZERO,
            &Event::L2capChannelRequest {
                handle,
                cid: signaling,
                psm: AVDTP_PSM,
            },
        )
        .unwrap();
        sink.handle_core_event(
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
        while sink.poll_action().is_some() {}
        while sink.poll_event().is_some() {}
        sink.handle = Some(handle);
        (handle, signaling)
    }

    #[test]
    fn inbound_set_configuration_is_validated_before_accepting() {
        let mut sink = sink_with::<64>(SinkConfig::default());
        let (handle, signaling) = inbound_signaling(&mut sink);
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
        sink.handle_core_event(
            Instant::ZERO,
            &Event::L2capData {
                handle,
                cid: signaling,
                data: &rejected,
            },
        )
        .unwrap();
        match sink.poll_action().expect("set configuration reject") {
            L2capAction::Send { data, .. } => {
                assert_eq!(data, &[0x63, 0x03, 0x07, 0xC2]);
            }
            other => panic!("unexpected action {other:?}"),
        }
        assert!(sink.codec().is_none());
        assert!(sink.avdtp.stream().is_none());
        assert_eq!(sink.avdtp.local_seps()[0].state, avdtp::StreamState::Idle);
        while let Some(event) = sink.poll_event() {
            assert!(!matches!(event, A2dpEvent::Configured { .. }));
        }
    }

    #[test]
    fn rejected_delay_report_keeps_the_stream_alive() {
        let (mut sink, handle, signaling) = configured_sink_with_delay_report();
        let rejected = [
            0x03,
            avdtp::SignalId::DelayReporting.as_raw(),
            avdtp::ProtocolError::NotSupportedCommand.as_raw(),
        ];
        sink.handle_core_event(
            Instant::ZERO,
            &Event::L2capData {
                handle,
                cid: signaling,
                data: &rejected,
            },
        )
        .unwrap();
        assert!(sink.avdtp.stream().is_some());
        assert_eq!(sink.state(), SinkState::Listening);
        assert!(sink.delay_unsupported);
        while let Some(event) = sink.poll_event() {
            assert!(
                !matches!(event, A2dpEvent::Error(_)),
                "a rejected delay report must not fail the stream: {event:?}"
            );
        }
        assert!(sink.poll_action().is_none());
    }

    #[test]
    fn timed_out_delay_report_keeps_the_stream_alive() {
        let (mut sink, _handle, _signaling) = configured_sink_with_delay_report();
        let deadline = sink
            .avdtp
            .next_deadline()
            .expect("delay report transaction deadline");
        let now = deadline.wrapping_add(Duration::from_millis(1));
        sink.handle_timeout(now);
        assert!(sink.avdtp.stream().is_some());
        assert!(sink.delay_unsupported);
        while let Some(event) = sink.poll_event() {
            assert!(
                !matches!(event, A2dpEvent::Error(_)),
                "a timed-out delay report must not fail the stream: {event:?}"
            );
        }
    }

    fn poll_send(sink: &mut A2dpSink<'static>, cid: ChannelId) -> Vec<u8> {
        let data = match sink.poll_action().expect("send action") {
            L2capAction::Send { cid: actual, data } => {
                assert_eq!(actual, cid);
                data.to_vec()
            }
            other => panic!("unexpected action {other:?}"),
        };
        sink.handle_core_event(Instant::ZERO, &Event::L2capTxReady { cid })
            .unwrap();
        data
    }

    fn feed_inbound(sink: &mut A2dpSink<'static>, handle: ConnHandle, cid: ChannelId, data: &[u8]) {
        sink.handle_core_event(Instant::ZERO, &Event::L2capData { handle, cid, data })
            .unwrap();
    }

    #[test]
    fn sink_probes_delay_reporting_after_get_capabilities_fallback() {
        let mut sink = sink_with::<64>(SinkConfig::default());
        let handle = ConnHandle::new(1).unwrap();
        let signaling = ChannelId::new(0x40).unwrap();
        sink.connect_direct(Instant::ZERO, handle, BdAddr::NULL)
            .unwrap();
        let _ = sink.poll_action();
        sink.handle_core_event(
            Instant::ZERO,
            &Event::L2capChannelOpened {
                handle,
                cid: signaling,
                psm: AVDTP_PSM,
                mtu: 672,
                direction: bt_classic_core::ChannelDirection::Outbound,
            },
        )
        .unwrap();

        let discover = poll_send(&mut sink, signaling);
        assert_eq!(discover[1], avdtp::SignalId::Discover.as_raw());
        let discover_label = discover[0] >> 4;
        // One source SEP: seid 1, audio, not in use.
        feed_inbound(
            &mut sink,
            handle,
            signaling,
            &[(discover_label << 4) | 0x02, 0x01, 0x04, 0x00],
        );

        let get_all = poll_send(&mut sink, signaling);
        assert_eq!(get_all[1], avdtp::SignalId::GetAllCapabilities.as_raw());
        let get_all_label = get_all[0] >> 4;
        feed_inbound(
            &mut sink,
            handle,
            signaling,
            &[
                (get_all_label << 4) | 0x03,
                avdtp::SignalId::GetAllCapabilities.as_raw(),
                avdtp::ProtocolError::NotSupportedCommand.as_raw(),
            ],
        );

        let get_capabilities = poll_send(&mut sink, signaling);
        assert_eq!(
            get_capabilities[1],
            avdtp::SignalId::GetCapabilities.as_raw()
        );
        let get_capabilities_label = get_capabilities[0] >> 4;
        let basic_capabilities = [
            0x01u8, 0x00, // Media Transport
            0x07, 0x06, 0x00, 0x00, 0x18, 0x4a, 0x11, 0x11, // SBC
        ];
        let mut response = vec![
            (get_capabilities_label << 4) | 0x02,
            avdtp::SignalId::GetCapabilities.as_raw(),
        ];
        response.extend_from_slice(&basic_capabilities);
        feed_inbound(&mut sink, handle, signaling, &response);

        // Get Capabilities legally omits Delay Reporting, but the sink probes
        // it because it supports the mandatory SNK feature.
        let set_configuration = poll_send(&mut sink, signaling);
        assert_eq!(
            set_configuration[1],
            avdtp::SignalId::SetConfiguration.as_raw()
        );
        let set_configuration_label = set_configuration[0] >> 4;
        assert!(
            set_configuration[4..]
                .windows(2)
                .any(|window| window == [0x08, 0x00]),
            "Delay Reporting capability missing: {set_configuration:?}"
        );

        // The peer rejects Delay Reporting; the sink retries without it.
        feed_inbound(
            &mut sink,
            handle,
            signaling,
            &[
                (set_configuration_label << 4) | 0x03,
                avdtp::SignalId::SetConfiguration.as_raw(),
                0x08,
                avdtp::ProtocolError::UnsupportedConfiguration.as_raw(),
            ],
        );
        let retry = poll_send(&mut sink, signaling);
        assert_eq!(retry[1], avdtp::SignalId::SetConfiguration.as_raw());
        let retry_label = retry[0] >> 4;
        assert!(
            !retry[4..].windows(2).any(|window| window == [0x08, 0x00]),
            "Delay Reporting was not removed from the retry: {retry:?}"
        );
        feed_inbound(
            &mut sink,
            handle,
            signaling,
            &[
                (retry_label << 4) | 0x02,
                avdtp::SignalId::SetConfiguration.as_raw(),
            ],
        );

        let open = poll_send(&mut sink, signaling);
        assert_eq!(open[1], avdtp::SignalId::Open.as_raw());
        assert!(sink.codec().is_some());
        assert!(sink.avdtp.stream().is_some_and(|stream| {
            !stream
                .capabilities
                .windows(2)
                .any(|window| window == [0x08, 0x00])
        }));
        while let Some(event) = sink.poll_event() {
            assert!(
                !matches!(event, A2dpEvent::Error(_)),
                "fallback negotiation must not fail: {event:?}"
            );
        }
    }

    fn configured_sink_with_delay_report() -> (A2dpSink<'static>, ConnHandle, ChannelId) {
        let mut sink = sink_with::<64>(SinkConfig::default());
        let (handle, signaling) = inbound_signaling(&mut sink);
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
            0x08,
            0x00,
        ];
        sink.handle_core_event(
            Instant::ZERO,
            &Event::L2capData {
                handle,
                cid: signaling,
                data: &accepted,
            },
        )
        .unwrap();
        match sink.poll_action().expect("set configuration accept") {
            L2capAction::Send { data, .. } => assert_eq!(data, &[0x62, 0x03]),
            other => panic!("unexpected action {other:?}"),
        }
        // The signaling channel carries one message at a time; acknowledge the
        // Accept so the queued initial Delay Report is transmitted.
        sink.handle_core_event(Instant::ZERO, &Event::L2capTxReady { cid: signaling })
            .unwrap();
        match sink.poll_action().expect("initial delay report") {
            L2capAction::Send { data, .. } => {
                assert_eq!(data[1], avdtp::SignalId::DelayReporting.as_raw());
                assert_eq!(data[2], 0x08);
                assert_eq!(&data[3..5], &[0, 0]);
            }
            other => panic!("unexpected action {other:?}"),
        }
        (sink, handle, signaling)
    }

    #[test]
    fn inbound_set_configuration_adopts_the_exact_requested_configuration() {
        let mut sink = sink_with::<64>(SinkConfig::default());
        let (handle, signaling) = inbound_signaling(&mut sink);
        // 48 kHz mono, 8 blocks, 4 subbands, SNR, bitpool 17: deliberately
        // different from the sink's default preferences.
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
        sink.handle_core_event(
            Instant::ZERO,
            &Event::L2capData {
                handle,
                cid: signaling,
                data: &accepted,
            },
        )
        .unwrap();
        match sink.poll_action().expect("set configuration accept") {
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
        assert_eq!(sink.codec().map(|codec| codec.sbc), Some(expected));
        assert!(matches!(
            sink.poll_event(),
            Some(A2dpEvent::Configured { codec, .. }) if codec.sbc == expected
        ));
    }
}
