//! The A2DP sink facade: AVDTP setup, RTP reception, SBC decoding, and PCM
//! output buffering.

use bt_core::{debug, info, warn};

use bt_classic_core::pcm::PcmRing;
use bt_classic_core::{
    ChannelId, CoreEventHandler, Event, HostOps, L2capAction, L2capEvent, LinkEvent, OwnerId, Psm,
    Registrar, Timeline, sdp::SdpProbe, sdp::SdpProbeOutcome,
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
    A2dpEvent, CodecConfig, Deferred, MAX_EVENTS, MAX_SBC_CAPABILITIES_LEN,
    encode_reconfigure_sbc_capabilities, encode_sbc_capabilities,
};
use crate::rtp;
use crate::sdp::RecordInfo;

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
/// for other SBC configurations. A packet that arrives behind the expected
/// timestamp by more than this window is dropped as late, and an out-of-order
/// packet is held for at most this long before the missing frames are declared
/// lost.
pub const DEFAULT_JITTER_TARGET: u32 = 128 * 8;

/// Maximum number of out-of-order media packets the sink holds while waiting
/// for missing sequence numbers or the jitter deadline.
///
/// The reorder buffer is bounded, so a longer burst of reordering is resolved
/// by declaring the oldest gap lost and releasing the held packets in sequence
/// order. Each slot holds one media payload up to [`MAX_REORDER_PAYLOAD`]
/// bytes; packets with more than one frame are bounded by the negotiated
/// media MTU.
pub const MAX_REORDER_PACKETS: usize = 8;

/// Maximum SBC payload bytes copied into one reorder slot.
const MAX_REORDER_PAYLOAD: usize = 672;

/// Maximum SBC frames accepted in one forward gap or timestamp jump.
///
/// A larger jump is treated as an implausible RTP timestamp and rejected as
/// malformed instead of moving the receive timeline far into the future.
const MAX_GAP_FRAMES: u32 = 4096;

/// One out-of-order packet held until its sequence turn or the jitter deadline.
struct ReorderSlot {
    sequence: u16,
    timestamp: u32,
    frame_count: u8,
    arrived: Instant,
    len: usize,
    data: [u8; MAX_REORDER_PAYLOAD],
}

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

/// A deferred sink signaling operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SinkAction {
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
    ///
    /// Packets with a timestamp behind the expected one by more than this
    /// value are dropped as late, and an out-of-order packet waits at most this
    /// long (converted to time at the negotiated sample rate) for a missing
    /// sequence number before the gap is declared lost.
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
    /// RTP packets accepted, decoded, and appended to the PCM ring.
    pub received: u32,
    /// SBC frames lost, confirmed after the reorder window or from a timestamp
    /// gap.
    pub lost: u32,
    /// Packets dropped because they arrived after the reorder window, outside
    /// the replay history, or with a timestamp behind the jitter window.
    pub late: u32,
    /// Packets dropped because their sequence number was already delivered or
    /// is still held in the reorder buffer.
    pub duplicate: u32,
    /// Packets accepted out of sequence order and held for reordering.
    pub reordered: u32,
    /// Packets that failed RTP, AVDTP, or SBC validation, including the first
    /// non-RTP media packet that tears down the stream.
    pub malformed: u32,
    /// PCM frames dropped because the output ring was full.
    pub overruns: u32,
}

/// A sans-IO A2DP sink.
///
/// The decoded PCM ring borrows caller-provided storage through [`PcmRing`], so
/// the application can place it in a `static`, a `StaticCell`, or DMA-capable
/// memory. The ring capacity is the slice length.
///
/// Incoming media is validated and decoded transactionally. Out-of-order
/// packets are held in a small bounded reorder buffer and released in sequence
/// order once the gap is filled or the jitter deadline expires; loss is only
/// committed after that deadline. The facade performs no playback pacing,
/// automatic clock-drift compensation, or render-delay accounting: the caller
/// drives `read_pcm`, can discard PCM for drift control, and can use
/// [`A2dpSink::buffered_delay`] as an input to [`A2dpSink::queue_delay_report`].
pub struct A2dpSink<'a> {
    config: SinkConfig,
    avdtp: Session,
    discovery: SdpProbe<RecordInfo>,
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
    pending: Option<Deferred<SinkAction>>,
    discover_for_connect: bool,
    awaiting_configuration: bool,
    remote_record: Option<RecordInfo>,
    state: SinkState,
    pcm: PcmRing<'a, i16>,
    scratch: [i16; bt_classic_sbc::MAX_PCM_SAMPLES],
    /// Next sequence number to deliver.
    next_sequence: u16,
    /// Expected RTP timestamp of the next packet to deliver.
    next_timestamp: u32,
    /// Highest sequence number delivered, anchoring the duplicate bitmap.
    highest_sequence: u16,
    /// Bit `n` records that `highest_sequence - n` was delivered.
    seen: u32,
    /// Whether the first media packet established the receive timeline.
    have_sequence: bool,
    /// Bounded out-of-order hold buffer.
    reorder: [Option<ReorderSlot>; MAX_REORDER_PACKETS],
    /// When the oldest held gap must be declared lost and released.
    jitter_deadline: Option<Instant>,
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
            discovery: crate::sdp::sink_probe(),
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
            pending: None,
            discover_for_connect: false,
            awaiting_configuration: false,
            remote_record: None,
            state: SinkState::Idle,
            pcm,
            scratch: [0; bt_classic_sbc::MAX_PCM_SAMPLES],
            next_sequence: 0,
            next_timestamp: 0,
            highest_sequence: 0,
            seen: 0,
            have_sequence: false,
            reorder: core::array::from_fn(|_| None),
            jitter_deadline: None,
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

    /// Returns the delay represented by buffered PCM, in tenths of a
    /// millisecond.
    ///
    /// This is the duration of the decoded samples currently waiting in the
    /// PCM ring at the negotiated sample rate. It excludes any audio still in
    /// the reorder hold buffer, output-device latency, and render delay. A
    /// caller can use it to build an accurate Delay Report value for
    /// [`Self::queue_delay_report`].
    #[must_use]
    pub fn buffered_delay(&self) -> u16 {
        let rate = u64::from(self.codec.map_or(44100, |codec| codec.sample_rate())).max(1);
        let frames = self.buffered_frames() as u64;
        (frames.saturating_mul(10_000) / rate).min(u64::from(u16::MAX)) as u16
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

    /// Starts listening for an inbound stream.
    ///
    /// When the ACL handle is already known, the sink also queries the peer's
    /// Audio Source record so the remote AVDTP version and service record are
    /// available during setup.
    pub fn listen(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if !matches!(self.state, SinkState::Idle) {
            return Err(Error::UnexpectedState);
        }
        self.listening = true;
        if let Some(handle) = self.handle {
            self.begin_discovery(handle, false);
        } else {
            self.state = SinkState::WaitingForLink;
        }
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
    ///
    /// SDP discovery starts when the ACL connection handle for `addr` is known
    /// (through [`bt_classic_core::Event::Connected`]). A tracked ACL handle
    /// for a different peer is never used for this request.
    pub fn connect(&mut self, now: Instant, addr: BdAddr) -> Result<(), Error> {
        if !matches!(self.state, SinkState::Idle) {
            return Err(Error::UnexpectedState);
        }
        self.now = now;
        match self.handle {
            Some(handle) if self.addr == Some(addr) => {
                self.addr = Some(addr);
                self.connect_requested = false;
                self.begin_discovery(handle, true);
                Ok(())
            }
            Some(_) => {
                let _ = self.avdtp.disconnect();
                self.handle = None;
                self.addr = Some(addr);
                self.connect_requested = true;
                self.state = SinkState::WaitingForLink;
                Ok(())
            }
            None => {
                self.addr = Some(addr);
                self.connect_requested = true;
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

    /// Disconnects the stream and signaling channel.
    pub fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if let Some(handle) = self.handle {
            self.discovery.abort(handle);
        }
        let result = self.avdtp.disconnect();
        self.listening = false;
        self.clear_connection_state();
        result
    }

    /// Starts an open sink stream.
    ///
    /// This works for a stream opened by either role and for resuming a
    /// suspended stream.
    pub fn start(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if !matches!(self.state, SinkState::Open | SinkState::Suspended) {
            return Err(Error::UnexpectedState);
        }
        let seid = self.remote_seid.ok_or(Error::UnexpectedState)?;
        self.schedule_action(SinkAction::Start { seid })
    }

    /// Suspends an active stream.
    pub fn suspend(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if self.state != SinkState::Streaming {
            return Err(Error::UnexpectedState);
        }
        let seid = self.remote_seid.ok_or(Error::UnexpectedState)?;
        self.schedule_action(SinkAction::Suspend { seid })
    }

    /// Closes the stream while keeping the ACL and listening state.
    ///
    /// An active stream stays in [`SinkState::Closing`] until the peer confirms
    /// the release. Calling `close` while setup is in progress cancels discovery
    /// and signaling work.
    pub fn close(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if self.state == SinkState::Closing {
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
            self.state = SinkState::Closing;
            if let Err(error) = self.schedule_action(SinkAction::Close { seid }) {
                self.state = previous;
                return Err(error);
            }
            return Ok(());
        }
        if let Some(handle) = self.handle {
            self.discovery.abort(handle);
        }
        let _ = self.avdtp.disconnect();
        self.stop_stream();
        self.connect_requested = false;
        self.discover_for_connect = false;
        self.awaiting_security = false;
        self.initiated = false;
        self.state = self.resting_state();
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
        self.state = SinkState::Aborting;
        if let Err(error) = self.schedule_action(SinkAction::Abort { seid }) {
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
        self.schedule_action(SinkAction::Reconfigure { seid, config })
    }

    /// Requests the peer's current stream configuration.
    ///
    /// The result is delivered as [`A2dpEvent::ConfigurationReceived`].
    pub fn get_configuration(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        let stream = self.avdtp.stream().ok_or(Error::UnexpectedState)?;
        let seid = stream.remote_seid;
        self.schedule_action(SinkAction::GetConfiguration { seid })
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
        if let Some(pending) = self.pending {
            deadline = bt_core::earliest([deadline, Some(pending.retry_at)]);
        }
        bt_core::earliest([deadline, self.delay_due, self.jitter_deadline])
    }

    /// Expires timers and retries deferred operations.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.now = now;
        self.service_delay();
        self.service_jitter(now);
        self.avdtp.handle_timeout(now);
        self.drain_avdtp();
        self.run_pending(false);
        self.try_open();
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
        if matches!(
            self.pending,
            Some(Deferred {
                action: SinkAction::Open { .. },
                ..
            })
        ) {
            return;
        }
        self.pending_open = false;
        self.state = SinkState::Opening;
        if let Err(error) = self.schedule_action(SinkAction::Open { seid }) {
            self.fail(error);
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
                        self.begin_discovery(handle, true);
                    } else if self.listening {
                        self.begin_discovery(handle, false);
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
                            let _ = self.begin_signaling(handle);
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
                Ok(SdpProbeOutcome::Complete { info, .. }) => self.finish_discovery(info),
                Ok(SdpProbeOutcome::Record { .. } | SdpProbeOutcome::Ignored) => {}
                Err(error) => self.handle_discovery_error(error.into()),
            }
            return Ok(());
        }

        let media = matches!(
            event.l2cap(),
            Some(L2capEvent::Data { handle, cid, .. })
                if Some(cid) == self.avdtp.media_cid() && self.handle == Some(handle)
        );

        // Media payloads are decoded directly from the borrowed event, so only
        // validate them here instead of letting AVDTP retain a copy.
        let mut accepted_media = false;
        let result = match event.l2cap() {
            Some(L2capEvent::Data { cid, data, .. }) if media => {
                match self.avdtp.validate_media_data(now, cid, data) {
                    Ok(accepted) => {
                        accepted_media = accepted;
                        Ok(())
                    }
                    Err(error) => Err(error),
                }
            }
            _ => self.avdtp.handle_core_event(now, event),
        };
        self.drain_avdtp();
        result?;
        if media && !accepted_media {
            // The AVDTP session tore the stream down for a non-RTP first
            // packet; keep the facade's malformed counter consistent with it.
            self.stats.malformed = self.stats.malformed.saturating_add(1);
        }

        if let Some(L2capEvent::Data { data, .. }) = event.l2cap()
            && media
            && accepted_media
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

    fn begin_discovery(&mut self, handle: ConnHandle, for_connect: bool) {
        if self.discovery.is_active() {
            return;
        }
        match self.discovery.start(handle) {
            Ok(()) => {
                self.state = SinkState::Discovering;
                self.discover_for_connect = for_connect;
            }
            Err(error) => {
                self.discover_for_connect = false;
                self.fail(error.into());
            }
        }
    }

    fn finish_discovery(&mut self, info: RecordInfo) {
        self.remote_record = Some(info);
        let for_connect = self.discover_for_connect;
        self.discover_for_connect = false;
        if for_connect {
            if let Some(handle) = self.handle {
                let _ = self.begin_signaling(handle);
            }
        } else if self.state == SinkState::Discovering {
            self.state = self.resting_state();
        }
    }

    fn handle_discovery_error(&mut self, error: Error) {
        self.connect_requested = false;
        self.discover_for_connect = false;
        self.emit(A2dpEvent::Error(error));
        if self.state == SinkState::Discovering {
            self.state = self.resting_state();
        }
    }

    fn begin_signaling(&mut self, handle: ConnHandle) -> Result<(), Error> {
        if self.avdtp.signaling_cid().is_some() {
            if self.initiated {
                self.drive_endpoint_discovery();
            } else {
                self.state = SinkState::Connecting;
            }
            return Ok(());
        }
        match self.avdtp.connect_signaling(self.now, handle) {
            Ok(initiated) => {
                // A source that opened the signaling channel itself is the
                // initiator; a sink only answers its commands.
                self.initiated = initiated;
                self.state = SinkState::Connecting;
                Ok(())
            }
            Err(Error::InsufficientSecurity) => {
                self.awaiting_security = true;
                self.state = SinkState::WaitingForSecurity;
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
        self.state = SinkState::FindingEndpoint;
        self.dispatch_action(SinkAction::Discover);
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
                    self.drive_endpoint_discovery();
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
                    if let Err(error) = self.try_next_source_sep() {
                        self.fail(error);
                    }
                }
            }
            avdtp::Event::Configured { remote_seid, .. } => {
                // This event also arrives after a Reconfigure, so always adopt
                // the current stream configuration instead of only doing it on
                // the first negotiation.
                self.remote_seid = Some(remote_seid);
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
                let Some(stream) = self.avdtp.stream() else {
                    self.fail(Error::UnexpectedState);
                    return;
                };
                let stream_state = stream.state;
                let initiator = stream.initiator;
                match stream_state {
                    StreamState::Configured => {
                        if initiator && self.remote_seid.is_some() {
                            self.pending_open = true;
                            self.state = SinkState::Opening;
                        } else {
                            self.state = SinkState::Configured;
                        }
                    }
                    StreamState::Open => {
                        // Reconfigure leaves the stream OPEN: keep the current
                        // facade state and do not issue Open.
                        if !matches!(
                            self.state,
                            SinkState::Open | SinkState::Suspended | SinkState::Streaming
                        ) {
                            self.state = SinkState::Open;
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
                    self.state = SinkState::Opening;
                    self.request_start();
                } else {
                    self.state = SinkState::Open;
                    self.run_pending(true);
                }
            }
            avdtp::Event::MediaConnected { .. } => {
                if self.state == SinkState::Opening {
                    self.state = SinkState::Open;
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
                    .take_if(|pending| matches!(pending.action, SinkAction::Start { .. }));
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
                // The peer was faster than a Suspend still waiting to be sent.
                self.pending
                    .take_if(|pending| matches!(pending.action, SinkAction::Suspend { .. }));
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
            avdtp::Event::Closed { .. } => {
                info!("a2dp", "sink stream closed");
                let active = self.codec.is_some() || self.remote_seid.is_some();
                self.stop_stream();
                self.pending = None;
                self.state = self.resting_state();
                if active && let Some(handle) = self.handle {
                    self.emit(A2dpEvent::Closed { handle });
                }
            }
            avdtp::Event::Aborted { .. } => {
                info!("a2dp", "sink stream aborted");
                let active = self.codec.is_some();
                self.stop_stream();
                self.pending = None;
                self.state = self.resting_state();
                if active && let Some(handle) = self.handle {
                    self.emit(A2dpEvent::Aborted { handle });
                }
            }
            avdtp::Event::MediaClosed { reason, .. } => {
                if matches!(self.state, SinkState::Closing | SinkState::Aborting) {
                    return;
                }
                info!("a2dp", "sink media closed");
                let active = self.codec.is_some()
                    || self.remote_seid.is_some()
                    || self.state == SinkState::Opening
                    || self.state == SinkState::Open;
                self.stop_stream();
                self.pending = None;
                self.state = self.resting_state();
                if active && let Some(handle) = self.handle {
                    self.emit(A2dpEvent::MediaClosed { handle, reason });
                }
            }
            avdtp::Event::SignalingClosed { handle, reason } => {
                info!("a2dp", "signaling closed");
                self.stop_stream();
                self.pending = None;
                self.discover_for_connect = false;
                self.awaiting_configuration = false;
                self.connect_requested = false;
                self.awaiting_security = false;
                self.initiated = false;
                self.state = self.resting_state();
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
                // Get Capabilities omits non-basic categories. Remember that
                // this response may omit Delay Reporting (A2DP-SNK-023).
                self.capabilities_fallback = true;
                self.dispatch_action(SinkAction::GetCapabilities { seid, all: false });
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
                if self.try_next_source_sep().is_err() {
                    self.fail(Error::Rejected(error));
                }
            }
            avdtp::Event::Rejected {
                signal: avdtp::SignalId::GetCapabilities,
                error,
                detail: _,
            } => {
                if self.try_next_source_sep().is_err() {
                    self.fail(Error::Rejected(error));
                }
            }
            avdtp::Event::Rejected {
                signal: avdtp::SignalId::DelayReporting,
                error: _,
                detail: _,
            } => {
                self.mark_delay_unsupported();
            }
            avdtp::Event::Rejected {
                signal:
                    avdtp::SignalId::Suspend
                    | avdtp::SignalId::Reconfigure
                    | avdtp::SignalId::GetConfiguration,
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
            avdtp::Event::Timeout {
                signal: avdtp::SignalId::DelayReporting,
            } => {
                self.mark_delay_unsupported();
            }
            avdtp::Event::Timeout {
                signal:
                    avdtp::SignalId::Suspend
                    | avdtp::SignalId::Reconfigure
                    | avdtp::SignalId::GetConfiguration,
            } => {
                self.pending = None;
                self.awaiting_configuration = false;
                self.emit(A2dpEvent::Error(Error::Timeout));
            }
            avdtp::Event::Timeout { .. } => self.fail(Error::Timeout),
            avdtp::Event::ProtocolError { error } => self.fail(Error::Malformed(error)),
            avdtp::Event::Disconnected { .. } => {
                // The facade emits `Disconnected` once from the ACL link event;
                // the session has already reset its own state.
                self.reset_link();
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
        self.dispatch_action(SinkAction::GetCapabilities { seid, all: true });
        Ok(())
    }

    const fn sep_tried(&self, seid: u8) -> bool {
        self.tried_seps & (1u64 << seid) != 0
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
            let delay_reporting = remote
                .contains_category(crate::avdtp::signal::category::DELAY_REPORTING)
                || self.capabilities_fallback;
            Ok((config, delay_reporting))
        })();
        match result {
            Ok((config, delay_reporting)) => {
                self.codec = Some(CodecConfig::sbc(config));
                self.decoder = Some(Decoder::new());
                self.state = SinkState::Negotiating;
                self.dispatch_action(SinkAction::SetConfiguration {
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
        self.state = SinkState::Negotiating;
        self.dispatch_action(SinkAction::SetConfiguration {
            seid,
            config: codec.sbc,
            delay_reporting: false,
        });
        true
    }

    /// Requests an automatic Start for the initiator role.
    fn request_start(&mut self) {
        if matches!(
            self.state,
            SinkState::Streaming | SinkState::Suspended | SinkState::Closing | SinkState::Aborting
        ) {
            return;
        }
        if matches!(
            self.pending,
            Some(Deferred {
                action: SinkAction::Start { .. },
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
        self.dispatch_action(SinkAction::Start { seid });
    }

    /// Attempts `action` immediately, deferring it when the session is busy.
    fn schedule_action(&mut self, action: SinkAction) -> Result<(), Error> {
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

    fn dispatch_action(&mut self, action: SinkAction) {
        if let Err(error) = self.schedule_action(action) {
            self.fail(error);
        }
    }

    fn execute_action(&mut self, action: SinkAction) -> Result<(), Error> {
        match action {
            SinkAction::Discover => self.avdtp.discover(self.now),
            SinkAction::GetCapabilities { seid, all } => {
                if all {
                    self.avdtp.get_all_capabilities(self.now, seid)
                } else {
                    self.avdtp.get_capabilities(self.now, seid)
                }
            }
            SinkAction::SetConfiguration {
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
                self.attempted_delay_reporting = delay_reporting;
                self.state = SinkState::Negotiating;
                Ok(())
            }
            SinkAction::Open { seid } => {
                self.avdtp.open(self.now, seid)?;
                self.pending_open = false;
                self.state = SinkState::Opening;
                Ok(())
            }
            SinkAction::Start { seid } => {
                if self.avdtp.media_cid().is_none() {
                    return Err(Error::WouldBlock);
                }
                self.avdtp.start(self.now, seid)
            }
            SinkAction::Suspend { seid } => self.avdtp.suspend(self.now, seid),
            SinkAction::Reconfigure { seid, config } => {
                let mut capabilities = [0u8; MAX_SBC_CAPABILITIES_LEN];
                let len = encode_reconfigure_sbc_capabilities(
                    &bt_classic_sbc::Capabilities::from_config(config),
                    &mut capabilities,
                )?;
                self.avdtp.reconfigure(self.now, seid, &capabilities[..len])
            }
            SinkAction::Close { seid } => {
                self.avdtp.close(self.now, seid)?;
                self.state = SinkState::Closing;
                Ok(())
            }
            SinkAction::Abort { seid } => {
                self.avdtp.abort(self.now, seid)?;
                self.state = SinkState::Aborting;
                Ok(())
            }
            SinkAction::GetConfiguration { seid } => {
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

    fn pending_timeout(&mut self, action: SinkAction) {
        match action {
            SinkAction::Suspend { .. }
            | SinkAction::Reconfigure { .. }
            | SinkAction::GetConfiguration { .. } => {
                self.awaiting_configuration = false;
                self.emit(A2dpEvent::Error(Error::Timeout));
            }
            _ => self.fail(Error::Timeout),
        }
    }

    /// Decodes one media packet, validating and buffering it transactionally.
    fn receive_media(&mut self, data: &[u8]) {
        // Expire any hold-buffer gap whose deadline has already passed before
        // classifying the new packet.
        self.service_jitter(self.now);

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
        let samples_per_frame = (codec.sbc.pcm_frames() as u32).max(1);
        self.accept_packet(
            &packet.header,
            payload.frame_count,
            payload.data,
            samples_per_frame,
        );
    }

    /// Returns whether `data` is exactly `frame_count` structurally valid SBC
    /// frames matching the negotiated stream configuration.
    fn validate_payload(&self, frame_count: u8, data: &[u8]) -> bool {
        let Some(codec) = self.codec else {
            return false;
        };
        let mut remaining = data;
        for _ in 0..frame_count {
            let Ok(config) = Decoder::parse_config(remaining) else {
                return false;
            };
            let len = config.frame_len();
            if len > remaining.len() || !same_stream_config(config, codec.sbc) {
                return false;
            }
            remaining = &remaining[len..];
        }
        remaining.is_empty()
    }

    /// Classifies an accepted RTP packet and either delivers it or places it in
    /// the bounded reorder buffer.
    fn accept_packet(
        &mut self,
        header: &rtp::Header,
        frame_count: u8,
        data: &[u8],
        samples_per_frame: u32,
    ) {
        loop {
            if self.is_duplicate(header.sequence) {
                self.stats.duplicate = self.stats.duplicate.saturating_add(1);
                return;
            }

            if !self.have_sequence {
                if !self.validate_payload(frame_count, data) {
                    self.stats.malformed = self.stats.malformed.saturating_add(1);
                    return;
                }
                self.deliver_packet(
                    header.sequence,
                    header.timestamp,
                    frame_count,
                    data,
                    samples_per_frame,
                    true,
                );
                return;
            }

            let diff = header.sequence.wrapping_sub(self.next_sequence);
            if diff >= 0x8000 {
                // Behind the next sequence number and not a known duplicate:
                // it arrived after its reorder slot had already been skipped.
                self.stats.late = self.stats.late.saturating_add(1);
                return;
            }

            let delta = header.timestamp.wrapping_sub(self.next_timestamp) as i32;
            if diff == 0 {
                if delta < 0 && delta.unsigned_abs() > self.config.jitter_target {
                    self.stats.late = self.stats.late.saturating_add(1);
                    return;
                }
                if delta > 0 {
                    let frames = (delta as u32) / samples_per_frame;
                    if frames > u32::from(rtp::MAX_FRAMES as u8) {
                        self.stats.malformed = self.stats.malformed.saturating_add(1);
                        return;
                    }
                }
                if !self.validate_payload(frame_count, data) {
                    self.stats.malformed = self.stats.malformed.saturating_add(1);
                    return;
                }
                self.deliver_packet(
                    header.sequence,
                    header.timestamp,
                    frame_count,
                    data,
                    samples_per_frame,
                    false,
                );
                self.drain_ready();
                return;
            }

            // Future packet: it belongs to the reorder buffer. Its timestamp
            // must reflect between one and MAX_FRAMES frames per missing
            // packet, which bounds both forward timestamp jumps and sequence
            // jumps that the timestamp does not support.
            if delta < 0 {
                self.stats.late = self.stats.late.saturating_add(1);
                return;
            }
            let missing_packets = u32::from(diff);
            let delta_frames = (delta as u32) / samples_per_frame;
            let max_frames = missing_packets.saturating_mul(rtp::MAX_FRAMES as u32);
            if delta_frames < missing_packets
                || delta_frames > max_frames
                || delta_frames > MAX_GAP_FRAMES
            {
                self.stats.malformed = self.stats.malformed.saturating_add(1);
                return;
            }
            if data.len() > MAX_REORDER_PAYLOAD {
                self.stats.malformed = self.stats.malformed.saturating_add(1);
                return;
            }
            // Validate the SBC frames before holding the packet so a malformed
            // future packet does not occupy a reorder slot.
            if !self.validate_payload(frame_count, data) {
                self.stats.malformed = self.stats.malformed.saturating_add(1);
                return;
            }

            let Some(slot_index) = self.reorder.iter().position(Option::is_none) else {
                if self.flush_oldest_gap() {
                    continue;
                }
                self.stats.late = self.stats.late.saturating_add(1);
                return;
            };
            let mut slot = ReorderSlot {
                sequence: header.sequence,
                timestamp: header.timestamp,
                frame_count,
                arrived: self.now,
                len: data.len(),
                data: [0; MAX_REORDER_PAYLOAD],
            };
            slot.data[..data.len()].copy_from_slice(data);
            self.reorder[slot_index] = Some(slot);
            self.stats.reordered = self.stats.reordered.saturating_add(1);
            self.schedule_jitter();
            return;
        }
    }

    /// Decodes and commits the packet that is next in sequence order.
    ///
    /// The PCM append is rolled back on any SBC failure, and a malformed
    /// packet does not advance the ordering state.
    fn deliver_packet(
        &mut self,
        sequence: u16,
        timestamp: u32,
        frame_count: u8,
        data: &[u8],
        samples_per_frame: u32,
        first: bool,
    ) {
        let Some(dropped) = self.try_decode(frame_count, data) else {
            self.stats.malformed = self.stats.malformed.saturating_add(1);
            return;
        };

        let span = u32::from(frame_count).saturating_mul(samples_per_frame);
        let lost_frames = if first {
            0
        } else {
            let gap = timestamp.wrapping_sub(self.next_timestamp) as i32;
            if gap > 0 {
                (gap as u32) / samples_per_frame
            } else {
                0
            }
        };

        self.stats.received = self.stats.received.saturating_add(1);
        self.stats.lost = self.stats.lost.saturating_add(lost_frames);
        let dropped_u32 = u32::try_from(dropped).unwrap_or(u32::MAX);
        if dropped > 0 {
            self.stats.overruns = self.stats.overruns.saturating_add(dropped_u32);
        }

        if first {
            self.have_sequence = true;
            self.highest_sequence = sequence;
            self.seen = 1;
            self.next_sequence = sequence.wrapping_add(1);
            self.next_timestamp = timestamp.wrapping_add(span);
        } else {
            self.mark_delivered(sequence);
            self.next_sequence = sequence.wrapping_add(1);
            let end = timestamp.wrapping_add(span);
            if end.wrapping_sub(self.next_timestamp) as i32 > 0 {
                self.next_timestamp = end;
            }
        }

        let lost = lost_frames.min(u32::from(u16::MAX)) as u16;
        if lost > 0
            && let Some(handle) = self.handle
        {
            self.emit(A2dpEvent::RtpLoss { handle, lost });
        }
        if dropped > 0
            && let Some(handle) = self.handle
        {
            self.emit(A2dpEvent::PcmOverrun {
                handle,
                frames: dropped,
            });
        }
    }

    /// Decodes every frame of a packet into the PCM ring transactionally.
    ///
    /// Returns the number of overrun frames, or `None` when any frame is
    /// malformed. On failure the PCM ring, overrun count, and decoder state are
    /// restored before returning.
    fn try_decode(&mut self, frame_count: u8, data: &[u8]) -> Option<usize> {
        let codec = self.codec?;
        let mut decoder = self.decoder.take()?;
        let rollback = if frame_count > 1 {
            Some(decoder.clone())
        } else {
            None
        };
        let mark = self.pcm.len();
        let mut dropped = 0usize;
        let mut remaining = data;
        let mut ok = true;
        for _ in 0..frame_count {
            let frame_len = match Decoder::frame_len(remaining) {
                Ok(len) if len <= remaining.len() => len,
                _ => {
                    ok = false;
                    break;
                }
            };
            match decoder.decode(&remaining[..frame_len], &mut self.scratch) {
                Ok(info) if same_stream_config(info.config, codec.sbc) => {}
                _ => {
                    ok = false;
                    break;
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
        if ok && !remaining.is_empty() {
            ok = false;
        }
        if ok {
            self.decoder = Some(decoder);
            Some(dropped)
        } else {
            self.pcm.truncate(mark);
            match rollback {
                Some(snapshot) => self.decoder = Some(snapshot),
                None => self.decoder = Some(decoder),
            }
            None
        }
    }

    /// Releases held packets whose sequence number is now next, in order.
    fn drain_ready(&mut self) {
        while let Some(index) = self.reorder.iter().position(|slot| {
            slot.as_ref()
                .is_some_and(|packet| packet.sequence == self.next_sequence)
        }) {
            let Some(packet) = self.reorder[index].take() else {
                break;
            };
            let samples_per_frame = self.samples_per_frame();
            self.deliver_packet(
                packet.sequence,
                packet.timestamp,
                packet.frame_count,
                &packet.data[..packet.len],
                samples_per_frame,
                false,
            );
        }
        self.schedule_jitter();
    }

    /// Declares the gap before the earliest held packet lost and releases it.
    fn flush_oldest_gap(&mut self) -> bool {
        let Some((_, sequence)) = self.earliest_buffered() else {
            return false;
        };
        self.next_sequence = sequence;
        self.drain_ready();
        true
    }

    /// Expires gaps whose jitter deadline has elapsed.
    fn service_jitter(&mut self, now: Instant) {
        loop {
            let Some((index, _)) = self.earliest_buffered() else {
                self.jitter_deadline = None;
                return;
            };
            let Some(arrived) = self.reorder[index].as_ref().map(|packet| packet.arrived) else {
                self.jitter_deadline = None;
                return;
            };
            let deadline = arrived.wrapping_add(self.jitter_window());
            if !Instant::reached(now, deadline) {
                self.jitter_deadline = Some(deadline);
                return;
            }
            let Some(sequence) = self.reorder[index].as_ref().map(|packet| packet.sequence) else {
                continue;
            };
            if sequence != self.next_sequence {
                // Skip the missing sequences; releasing the held packet reports
                // the lost frames from its timestamp gap.
                self.next_sequence = sequence;
            }
            self.drain_ready();
        }
    }

    /// Returns the earliest held packet and its distance from `next_sequence`.
    fn earliest_buffered(&self) -> Option<(usize, u16)> {
        self.reorder
            .iter()
            .enumerate()
            .filter_map(|(index, slot)| {
                let slot = slot.as_ref()?;
                let distance = slot.sequence.wrapping_sub(self.next_sequence);
                (distance < 0x8000).then_some((index, distance))
            })
            .min_by_key(|(_, distance)| *distance)
            .map(|(index, distance)| (index, self.next_sequence.wrapping_add(distance)))
    }

    /// Schedules the earliest gap deadline from the oldest held packet.
    fn schedule_jitter(&mut self) {
        self.jitter_deadline = self.earliest_buffered().and_then(|(index, _)| {
            self.reorder[index]
                .as_ref()
                .map(|packet| packet.arrived.wrapping_add(self.jitter_window()))
        });
    }

    /// Converts the configured timestamp window to elapsed time.
    fn jitter_window(&self) -> Duration {
        let rate = u64::from(self.codec.map_or(44100, |codec| codec.sample_rate())).max(1);
        let units = u64::from(self.config.jitter_target);
        Duration::from_micros(units.saturating_mul(1_000_000) / rate)
    }

    fn samples_per_frame(&self) -> u32 {
        self.codec
            .map_or(128, |codec| codec.sbc.pcm_frames() as u32)
            .max(1)
    }

    /// Returns whether `sequence` has already been delivered or is buffered.
    fn is_duplicate(&self, sequence: u16) -> bool {
        if self.reorder.iter().any(|slot| {
            slot.as_ref()
                .is_some_and(|packet| packet.sequence == sequence)
        }) {
            return true;
        }
        if !self.have_sequence {
            return false;
        }
        let back = self.highest_sequence.wrapping_sub(sequence);
        back < 32 && (self.seen >> back) & 1 != 0
    }

    /// Records a successfully delivered packet in the duplicate history.
    fn mark_delivered(&mut self, sequence: u16) {
        if !self.have_sequence {
            self.have_sequence = true;
            self.highest_sequence = sequence;
            self.seen = 1;
            return;
        }
        let ahead = sequence.wrapping_sub(self.highest_sequence);
        if ahead > 0 && ahead < 0x8000 {
            self.seen = if ahead >= 32 {
                1
            } else {
                (self.seen << ahead) | 1
            };
            self.highest_sequence = sequence;
        } else if ahead == 0 {
            self.seen |= 1;
        } else {
            let back = self.highest_sequence.wrapping_sub(sequence);
            if back < 32 {
                self.seen |= 1 << back;
            }
        }
    }

    fn reset_reception(&mut self) {
        self.next_sequence = 0;
        self.next_timestamp = 0;
        self.highest_sequence = 0;
        self.seen = 0;
        self.have_sequence = false;
        self.jitter_deadline = None;
        for slot in &mut self.reorder {
            *slot = None;
        }
        self.ssrc = None;
        self.pcm.clear();
    }

    fn stop_stream(&mut self) {
        self.pending = None;
        self.codec = None;
        self.decoder = None;
        self.remote_seid = None;
        self.tried_seps = 0;
        self.reset_reception();
        self.delay = None;
        self.delay_due = None;
        self.pending_delay = None;
        self.last_reported_delay = None;
        self.delay_unsupported = false;
        self.pending_open = false;
        self.capabilities_fallback = false;
        self.attempted_delay_reporting = false;
        self.awaiting_configuration = false;
    }

    /// Clears connection-scoped state while leaving a queued SDP disconnect
    /// action intact for the caller to poll.
    fn clear_connection_state(&mut self) {
        self.stop_stream();
        self.handle = None;
        self.addr = None;
        self.connect_requested = false;
        self.discover_for_connect = false;
        self.awaiting_security = false;
        self.initiated = false;
        self.remote_record = None;
        self.state = self.resting_state();
    }

    fn reset_link(&mut self) {
        self.discovery.reset();
        self.clear_connection_state();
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
        self.pending = None;
        self.initiated = false;
        self.connect_requested = false;
        self.discover_for_connect = false;
        self.awaiting_security = false;
        if let Some(handle) = self.handle {
            self.discovery.abort(handle);
        }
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

    fn packet_with_frames(sequence: u16, timestamp: u32, frames: &[&[u8]]) -> Vec<u8> {
        let header = rtp::Header::new(sequence, timestamp, 0x1234_5678);
        let mut packet = vec![0u8; rtp::HEADER_LEN];
        header.encode(&mut packet).unwrap();
        packet.push(frames.len() as u8);
        for frame in frames {
            packet.extend_from_slice(frame);
        }
        packet
    }

    fn packet(sequence: u16, timestamp: u32, frame: &[u8]) -> Vec<u8> {
        packet_with_frames(sequence, timestamp, &[frame])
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

    fn advance(sink: &mut A2dpSink<'static>) {
        let now = sink.now.wrapping_add(Duration::from_secs(1));
        sink.handle_timeout(now);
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
    fn sequence_window_detects_duplicates_and_late_packets() {
        let frame = frame();
        let mut sink = ready_sink::<8192>();

        sink.receive_media(&packet(10, 0, &frame));
        sink.receive_media(&packet(11, 128, &frame));
        assert_eq!(sink.stats().received, 2);

        sink.receive_media(&packet(11, 128, &frame));
        sink.receive_media(&packet(10, 0, &frame));
        assert_eq!(sink.stats().received, 2);
        assert_eq!(sink.stats().duplicate, 2);
        assert_eq!(sink.stats().late, 0);

        // Never-received packets behind the expected sequence are late, not
        // duplicates.
        sink.receive_media(&packet(9, 0, &frame));
        assert_eq!(sink.stats().late, 1);
        assert_eq!(sink.stats().duplicate, 2);
    }

    #[test]
    fn late_packets_outside_the_jitter_window_are_dropped() {
        let frame = frame();
        let mut sink = ready_sink::<8192>();
        sink.receive_media(&packet(100, 0, &frame));
        let behind = 0u32.wrapping_sub(DEFAULT_JITTER_TARGET + 128);
        sink.receive_media(&packet(101, behind, &frame));
        assert_eq!(sink.stats().late, 1);
        assert_eq!(sink.stats().received, 1);

        sink.receive_media(&packet(101, 128, &frame));
        assert_eq!(sink.stats().received, 2);
    }

    #[test]
    fn sequence_and_timestamp_wrap_are_accepted() {
        let frame = frame();
        let mut sink = ready_sink::<8192>();
        sink.receive_media(&packet(65534, u32::MAX - 128, &frame));
        sink.receive_media(&packet(65535, u32::MAX, &frame));
        sink.receive_media(&packet(0, 127, &frame));
        sink.receive_media(&packet(1, 255, &frame));
        assert_eq!(sink.stats().received, 4);
        assert_eq!(sink.stats().lost, 0);
        assert_eq!(sink.stats().malformed, 0);
    }

    #[test]
    fn forward_gap_reports_loss_after_the_jitter_window() {
        let frame = frame();
        let mut sink = ready_sink::<8192>();
        sink.receive_media(&packet(1, 0, &frame));
        sink.receive_media(&packet(5, 512, &frame));
        assert_eq!(sink.stats().received, 1, "the gap is still pending");
        assert_eq!(sink.stats().lost, 0);

        advance(&mut sink);
        assert_eq!(sink.stats().received, 2);
        assert_eq!(sink.stats().lost, 3);
        let mut events = Vec::new();
        while let Some(event) = sink.poll_event() {
            events.push(event);
        }
        assert!(
            events
                .iter()
                .any(|event| matches!(event, A2dpEvent::RtpLoss { lost: 3, .. }))
        );
    }

    #[test]
    fn reordered_packets_inside_the_window_are_accepted_once() {
        let frame = frame();
        let mut sink = ready_sink::<8192>();
        sink.receive_media(&packet(10, 0, &frame));
        sink.receive_media(&packet(12, 256, &frame));
        assert_eq!(sink.stats().received, 1);
        assert_eq!(sink.stats().reordered, 1);

        // Sequence 11 fills the gap before the jitter deadline; the held packet
        // 12 is then released in order and no loss is reported.
        sink.receive_media(&packet(11, 128, &frame));
        assert_eq!(sink.stats().received, 3);
        assert_eq!(sink.stats().reordered, 1);
        assert_eq!(sink.stats().lost, 0);
        assert_eq!(sink.stats().late, 0);

        sink.receive_media(&packet(11, 128, &frame));
        assert_eq!(sink.stats().duplicate, 1);
        assert_eq!(sink.stats().received, 3);
    }

    #[test]
    fn reordered_packets_are_delivered_in_sequence_order() {
        let config = sbc_config();
        let mut encoder = bt_classic_sbc::Encoder::new(config).unwrap();
        let mut frames = Vec::new();
        for seed in [1000i16, -2000, 3000] {
            let mut pcm = [0i16; 256];
            for (index, sample) in pcm.iter_mut().enumerate() {
                *sample = seed.wrapping_add(index as i16 * 3);
            }
            let mut bytes = [0u8; bt_classic_sbc::MAX_FRAME_LEN];
            let len = encoder.encode(&pcm, &mut bytes).unwrap();
            frames.push(bytes[..len].to_vec());
        }

        let mut reference = [0i16; 768];
        let mut decoder = Decoder::new();
        let mut scratch = [0i16; 256];
        for (index, frame) in frames.iter().enumerate() {
            decoder.decode(frame, &mut scratch).unwrap();
            reference[index * 256..(index + 1) * 256].copy_from_slice(&scratch);
        }

        let mut sink = ready_sink::<8192>();
        sink.receive_media(&packet(10, 0, &frames[0]));
        sink.receive_media(&packet(12, 256, &frames[2]));
        sink.receive_media(&packet(11, 128, &frames[1]));
        assert_eq!(sink.stats().received, 3);
        assert_eq!(sink.stats().reordered, 1);
        assert_eq!(sink.stats().lost, 0);

        let mut out = [0i16; 768];
        assert_eq!(sink.read_pcm(&mut out), 768);
        assert_eq!(out, reference);
    }

    #[test]
    fn multi_frame_loss_counts_every_lost_frame() {
        let frame = frame();
        let mut sink = ready_sink::<8192>();
        let four = [&frame[..], &frame[..], &frame[..], &frame[..]];

        sink.receive_media(&packet_with_frames(1, 0, &four));
        assert_eq!(sink.stats().received, 1);
        // Sequence 2 (also four frames) is missing; sequence 3 starts at
        // 8 * 128 = 1024.
        sink.receive_media(&packet_with_frames(3, 1024, &four));
        assert_eq!(sink.stats().received, 1);

        advance(&mut sink);
        assert_eq!(sink.stats().received, 2);
        assert_eq!(sink.stats().lost, 4, "all four missing frames are counted");
        let mut events = Vec::new();
        while let Some(event) = sink.poll_event() {
            events.push(event);
        }
        assert!(
            events
                .iter()
                .any(|event| matches!(event, A2dpEvent::RtpLoss { lost: 4, .. }))
        );
    }

    #[test]
    fn malformed_multi_frame_packet_is_transactional() {
        let frame = frame();
        let mut bad_frame = frame.clone();
        bad_frame[3] ^= 0xff; // corrupt the SBC CRC, keeping the header valid

        let mut sink = ready_sink::<8192>();
        sink.receive_media(&packet(1, 0, &frame));
        assert_eq!(sink.stats().received, 1);
        assert_eq!(sink.buffered_samples(), 256);

        sink.receive_media(&packet_with_frames(2, 128, &[&frame, &bad_frame]));
        assert_eq!(sink.stats().malformed, 1);
        assert_eq!(sink.stats().received, 1);
        assert_eq!(sink.stats().lost, 0);
        assert_eq!(
            sink.buffered_samples(),
            256,
            "the valid first frame of the malformed packet must be rolled back"
        );

        // The malformed packet did not advance the ordering state, so a valid
        // retransmission at the same sequence is still accepted.
        sink.receive_media(&packet(2, 128, &frame));
        assert_eq!(sink.stats().malformed, 1);
        assert_eq!(sink.stats().received, 2);
        assert_eq!(sink.buffered_samples(), 512);
    }

    #[test]
    fn far_ahead_timestamp_is_rejected_without_poisoning() {
        let frame = frame();
        let mut sink = ready_sink::<8192>();
        sink.receive_media(&packet(1, 0, &frame));
        assert_eq!(sink.stats().received, 1);

        // A contiguous sequence number cannot justify a timestamp jump of
        // thousands of SBC frames.
        sink.receive_media(&packet(2, 1_000_000, &frame));
        assert_eq!(sink.stats().malformed, 1);
        assert_eq!(sink.stats().received, 1);
        assert_eq!(sink.stats().lost, 0);

        sink.receive_media(&packet(2, 128, &frame));
        assert_eq!(sink.stats().received, 2);
        assert_eq!(sink.stats().lost, 0);
    }

    #[test]
    fn buffered_delay_tracks_ring_fill() {
        let frame = frame();
        let mut sink = ready_sink::<8192>();
        sink.receive_media(&packet(1, 0, &frame));
        // 128 frames at 44.1 kHz is about 29 tenths of a millisecond.
        assert!(sink.buffered_delay() >= 28);
        assert!(sink.buffered_delay() <= 30);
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
        assert_eq!(sink.stats().received, 1, "the gap is still pending");
        assert_eq!(sink.stats().lost, 0);

        advance(&mut sink);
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
        assert_eq!(sink.stats().duplicate, 1);
        assert_eq!(sink.stats().late, 0);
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
        sink.pending = Some(Deferred {
            action: SinkAction::Start { seid: 1 },
            retry_at: sink.now.wrapping_add(START_RETRY),
            deadline: sink.now.wrapping_add(Duration::from_secs(30)),
        });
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
        assert_eq!(sink.state(), SinkState::Configured);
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

    #[test]
    fn security_state_from_another_handle_is_ignored() {
        let config = SinkConfig {
            avdtp: SessionConfig {
                security: SecurityRequirements::authenticated(),
                ..SessionConfig::default()
            },
            ..SinkConfig::default()
        };
        let mut sink = sink_with::<16>(config);
        let handle = ConnHandle::new(1).unwrap();
        let other = ConnHandle::new(2).unwrap();
        sink.connect_direct(Instant::ZERO, handle, BdAddr::NULL)
            .unwrap();
        while sink.poll_event().is_some() {}
        assert_eq!(sink.state(), SinkState::WaitingForSecurity);

        sink.handle_core_event(
            Instant::ZERO,
            &Event::AuthenticationComplete {
                handle: Some(other),
                addr: BdAddr::NULL,
                status: bt_core::Status::SUCCESS,
                security: SecurityState {
                    authenticated: true,
                    ..SecurityState::NONE
                },
            },
        )
        .unwrap();
        assert_eq!(sink.state(), SinkState::WaitingForSecurity);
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
    fn disconnect_then_listen_does_not_resume_the_old_initiator_role() {
        let mut sink = sink_with::<16>(SinkConfig::default());
        let handle = ConnHandle::new(1).unwrap();
        let signaling = bt_classic_core::ChannelId::new(0x40).unwrap();
        sink.connect_direct(Instant::ZERO, handle, BdAddr::NULL)
            .unwrap();
        while sink.poll_action().is_some() {}
        sink.disconnect(Instant::ZERO).unwrap();
        while sink.poll_action().is_some() {}
        sink.listen(Instant::ZERO).unwrap();
        assert_eq!(sink.state(), SinkState::WaitingForLink);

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
        assert_eq!(sink.state(), SinkState::Listening);
        while let Some(action) = sink.poll_action() {
            assert!(
                !matches!(
                    action,
                    L2capAction::Send { .. } | L2capAction::SdpConnect { .. }
                ),
                "a listening sink must not initiate discovery: {action:?}"
            );
        }
    }

    #[test]
    fn acl_disconnect_emits_one_disconnected_event() {
        let mut sink = sink_with::<16>(SinkConfig::default());
        let handle = ConnHandle::new(1).unwrap();
        sink.handle = Some(handle);
        sink.handle_core_event(
            Instant::ZERO,
            &Event::Disconnected {
                handle,
                addr: BdAddr::NULL,
                reason: bt_core::Status::SUCCESS,
            },
        )
        .unwrap();
        let mut disconnected = 0;
        while let Some(event) = sink.poll_event() {
            if matches!(event, A2dpEvent::Disconnected { .. }) {
                disconnected += 1;
            }
        }
        assert_eq!(disconnected, 1);
    }

    #[test]
    fn media_channel_loss_stops_streaming() {
        let mut sink = sink_with::<16>(SinkConfig::default());
        sink.handle = Some(ConnHandle::new(1).unwrap());
        sink.state = SinkState::Streaming;
        sink.codec = Some(CodecConfig::sbc(sbc_config()));
        sink.jitter_deadline = Some(Instant::ZERO);
        sink.handle_avdtp_event(avdtp::Event::MediaClosed {
            cid: bt_classic_core::ChannelId::new(0x40).unwrap(),
            reason: bt_core::Status::SUCCESS,
        });
        assert_eq!(sink.state(), SinkState::Idle);
        assert!(sink.codec().is_none());
        assert!(sink.jitter_deadline.is_none());
    }

    #[test]
    fn core_security_required_is_reported_for_the_tracked_link() {
        let mut sink = sink_with::<16>(SinkConfig::default());
        let handle = ConnHandle::new(1).unwrap();
        sink.handle = Some(handle);
        sink.handle_core_event(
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
            sink.poll_event(),
            Some(A2dpEvent::SecurityRequired { handle: reported, .. }) if reported == handle
        ));
    }

    fn drain_sink_actions(sink: &mut A2dpSink<'static>) {
        loop {
            let sent = match sink.poll_action() {
                Some(L2capAction::Send { cid, .. }) => Some(cid),
                Some(_) => None,
                None => break,
            };
            if let Some(cid) = sent {
                sink.handle_core_event(Instant::ZERO, &Event::L2capTxReady { cid })
                    .unwrap();
            }
        }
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

    #[test]
    fn sdp_failure_emits_error_and_returns_to_listening() {
        let mut sink = sink_with::<16>(SinkConfig::default());
        sink.listen(Instant::ZERO).unwrap();
        let handle = ConnHandle::new(1).unwrap();
        sink.handle_core_event(
            Instant::ZERO,
            &Event::Connected {
                handle,
                addr: BdAddr::new([1, 0, 0, 0, 0, 0]),
                role: bt_core::Role::Peripheral,
                encryption: Default::default(),
            },
        )
        .unwrap();
        while sink.poll_event().is_some() {}
        assert_eq!(sink.state(), SinkState::Discovering);
        assert!(matches!(
            sink.poll_action(),
            Some(L2capAction::SdpConnect { handle: target }) if target == handle
        ));
        sink.handle_core_event(
            Instant::ZERO,
            &Event::L2capChannelOpened {
                handle,
                cid: ChannelId::new(0x40).unwrap(),
                psm: bt_classic_core::sdp::SDP_PSM,
                mtu: 672,
                direction: bt_classic_core::ChannelDirection::Outbound,
            },
        )
        .unwrap();
        assert!(matches!(
            sink.poll_action(),
            Some(L2capAction::SdpSearch { .. })
        ));
        sink.handle_core_event(
            Instant::ZERO,
            &Event::SdpError {
                handle,
                error: bt_classic_core::SdpError::Malformed,
            },
        )
        .unwrap();
        assert_eq!(sink.state(), SinkState::Listening);
        assert!(matches!(
            sink.poll_event(),
            Some(A2dpEvent::Error(Error::Sdp(_)))
        ));
    }

    #[test]
    fn peer_initiated_stream_reports_configured_and_open() {
        let mut sink = sink_with::<64>(SinkConfig::default());
        let (handle, signaling) = inbound_signaling(&mut sink);
        let config = sbc_config();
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
                acp_seid: sink.local_seid,
                int_seid: Some(2),
                capabilities: &caps[..caps_len],
            },
            &mut packet,
        );
        sink.handle_core_event(
            Instant::ZERO,
            &Event::L2capData {
                handle,
                cid: signaling,
                data: &packet[..len],
            },
        )
        .unwrap();
        assert_eq!(sink.state(), SinkState::Configured);
        assert_eq!(sink.codec().map(|codec| codec.sbc), Some(config));
        drain_sink_actions(&mut sink);
        while sink.poll_event().is_some() {}

        let mut packet = [0u8; 32];
        let len = command_packet(
            2,
            avdtp::SignalId::Open,
            avdtp::Body::Seid(sink.local_seid),
            &mut packet,
        );
        sink.handle_core_event(
            Instant::ZERO,
            &Event::L2capData {
                handle,
                cid: signaling,
                data: &packet[..len],
            },
        )
        .unwrap();
        assert_eq!(sink.state(), SinkState::Open);
        drain_sink_actions(&mut sink);

        sink.start(Instant::ZERO).unwrap();
        let media = ChannelId::new(0x41).unwrap();
        sink.handle_core_event(
            Instant::ZERO,
            &Event::L2capChannelRequest {
                handle,
                cid: media,
                psm: AVDTP_PSM,
            },
        )
        .unwrap();
        sink.handle_core_event(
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
            match sink.poll_action() {
                Some(L2capAction::Send { data, .. })
                    if data[1] & 0x3f == avdtp::SignalId::Start.as_raw() =>
                {
                    break data.to_vec();
                }
                Some(_) => {}
                None => panic!("the sink did not send Start"),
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
        sink.handle_core_event(
            Instant::ZERO,
            &Event::L2capData {
                handle,
                cid: signaling,
                data: &packet[..len],
            },
        )
        .unwrap();
        assert_eq!(sink.state(), SinkState::Streaming);
    }

    #[test]
    fn close_waits_for_the_peer_and_emits_closed() {
        let mut sink = sink_with::<64>(SinkConfig::default());
        let (handle, signaling) = inbound_signaling(&mut sink);
        let config = sbc_config();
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
                acp_seid: sink.local_seid,
                int_seid: Some(2),
                capabilities: &caps[..caps_len],
            },
            &mut packet,
        );
        sink.handle_core_event(
            Instant::ZERO,
            &Event::L2capData {
                handle,
                cid: signaling,
                data: &packet[..len],
            },
        )
        .unwrap();
        drain_sink_actions(&mut sink);
        while sink.poll_event().is_some() {}
        let mut packet = [0u8; 32];
        let len = command_packet(
            2,
            avdtp::SignalId::Open,
            avdtp::Body::Seid(sink.local_seid),
            &mut packet,
        );
        sink.handle_core_event(
            Instant::ZERO,
            &Event::L2capData {
                handle,
                cid: signaling,
                data: &packet[..len],
            },
        )
        .unwrap();
        drain_sink_actions(&mut sink);
        while sink.poll_event().is_some() {}

        sink.close(Instant::ZERO).unwrap();
        assert_eq!(sink.state(), SinkState::Closing);
        let close = loop {
            match sink.poll_action() {
                Some(L2capAction::Send { data, .. })
                    if data[1] & 0x3f == avdtp::SignalId::Close.as_raw() =>
                {
                    break data.to_vec();
                }
                Some(_) => {}
                None => panic!("the sink did not send Close"),
            }
        };
        let label = close[0] >> 4;
        let mut packet = [0u8; 16];
        let len = response_packet(
            label,
            avdtp::SignalId::Close,
            avdtp::Body::Empty,
            &mut packet,
        );
        sink.handle_core_event(
            Instant::ZERO,
            &Event::L2capData {
                handle,
                cid: signaling,
                data: &packet[..len],
            },
        )
        .unwrap();
        assert_eq!(sink.state(), SinkState::Listening);
        assert!(
            sink.poll_event()
                .is_some_and(|event| matches!(event, A2dpEvent::Closed { .. }))
        );
    }

    #[test]
    fn stream_loss_and_signaling_close_emit_events() {
        let mut sink = sink_with::<16>(SinkConfig::default());
        let handle = ConnHandle::new(1).unwrap();
        sink.handle = Some(handle);
        sink.codec = Some(CodecConfig::sbc(sbc_config()));
        sink.state = SinkState::Streaming;
        sink.handle_avdtp_event(avdtp::Event::Aborted {
            local_seid: 1,
            remote_seid: 2,
        });
        assert_eq!(sink.state(), SinkState::Idle);
        assert!(matches!(
            sink.poll_event(),
            Some(A2dpEvent::Aborted { handle: reported }) if reported == handle
        ));

        sink.codec = Some(CodecConfig::sbc(sbc_config()));
        sink.state = SinkState::Streaming;
        sink.handle_avdtp_event(avdtp::Event::MediaClosed {
            cid: ChannelId::new(0x40).unwrap(),
            reason: bt_core::Status::SUCCESS,
        });
        assert_eq!(sink.state(), SinkState::Idle);
        assert!(matches!(
            sink.poll_event(),
            Some(A2dpEvent::MediaClosed { handle: reported, .. }) if reported == handle
        ));

        sink.handle_avdtp_event(avdtp::Event::SignalingClosed {
            handle,
            reason: bt_core::Status::SUCCESS,
        });
        assert!(matches!(
            sink.poll_event(),
            Some(A2dpEvent::SignalingClosed { handle: reported, .. }) if reported == handle
        ));
    }

    #[test]
    fn deferred_command_times_out_and_recovers() {
        let mut sink = sink_with::<16>(SinkConfig::default());
        sink.listen(Instant::ZERO).unwrap();
        let handle = ConnHandle::new(1).unwrap();
        sink.handle = Some(handle);
        sink.state = SinkState::Negotiating;
        sink.pending = Some(Deferred {
            action: SinkAction::Discover,
            retry_at: Instant::ZERO,
            deadline: Instant::from_micros(100),
        });
        sink.handle_timeout(Instant::from_micros(200));
        assert_eq!(sink.state(), SinkState::Listening);
        assert!(matches!(
            sink.poll_event(),
            Some(A2dpEvent::Error(Error::Timeout))
        ));
    }
}
