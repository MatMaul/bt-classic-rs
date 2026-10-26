//! Shared A2DP interoperability suite.
//!
//! Every live peer drives the same Rust-side `A2dpSource`/`A2dpSink` facades and
//! reports its observations through the same `key=value` result file. This
//! module contains the peer-independent test bodies. Each `interop_*.rs` file
//! declares a [`Backend`] describing what its peer can do and instantiates only
//! the tests that peer supports with the [`suite_tests!`] macro.
//!
//! A backend describes two kinds of support:
//!
//! - [`Reports`] — optional result fields. Tests assert a field only when the
//!   peer actually emits it, so the same body works across peers with different
//!   telemetry.
//! - [`Events`] — optional entries in the peer's comma-separated `events`
//!   field.
//!
//! The suite bodies always assert Rust-side behavior (state machines, PCM
//! statistics, counters, and application events). Peer-side assertions are
//! layered on top where the peer provides the data.
//!
//! Tests that require a feature a peer does not implement are deliberately not
//! instantiated for that peer. See each `interop_*.rs` module documentation for
//! the exact coverage matrix.
#![allow(dead_code, unused_imports, unused_macros)]

use std::time::{Duration as StdDuration, Instant as StdInstant};

use bt_classic_a2dp::avdtp::{
    self, Action as AvdtpAction, MediaType, SepType, Session, SessionConfig, StreamState,
};
use bt_classic_a2dp::{
    A2dpEvent, A2dpInput, A2dpSink, A2dpSource, SinkConfig, SinkState, SourceConfig, SourceState,
};
use bt_classic_core::{
    ChannelId, ChannelState, ConnHandle, Error, ErtmCounters, ErtmParams, Event as CoreEvent,
    Instant, L2capChannelParams, L2capMode, SecurityRequirements, Status,
};
use bt_classic_sbc::{
    AllocationMethod, BitpoolPolicy, Blocks, Capabilities, ChannelMode, Config as SbcConfig,
    Preferences, SamplingFrequency, Subbands,
};
use bt_classic_tests::support::{avdtp as shared_avdtp, record::CoreRecord};

use super::a2dp::{
    InteropSession, PACKETS, SessionOptions, SourceHarness, event_count, fill_pcm,
    narrow_sink_config, page_peer, pump_sink_recording, pump_source, pump_source_recording,
    send_media, wait_sink_streaming, wait_source_state, wait_source_streaming,
};
use super::interop::{
    Clock, HciLink, PEER_ADDR, Peer, PeerOutcome, PeerRole, PeerScenario, PeerTuning,
    connect_encrypted, secure_link,
};

// ---------------------------------------------------------------------------
// Backend capabilities
// ---------------------------------------------------------------------------

/// Result fields a peer may emit. Tests gate optional assertions on these so a
/// single test body works against every peer.
#[derive(Clone, Copy, Debug)]
pub struct Reports {
    /// The peer reports the A2DP version it resolved through SDP.
    pub sdp_version: bool,
    /// A sink peer inspected our Audio Source record's service class.
    pub sdp_source_class: bool,
    /// A sink peer inspected whether our Audio Source record also claims the
    /// Audio Sink class.
    pub sdp_sink_class: bool,
    /// A sink peer reports the AVDTP PSM found in our record.
    pub sdp_avdtp_psm: bool,
    /// A sink peer reports our Audio Source feature flags.
    pub sdp_features: bool,
    /// The peer reports whether it configured the stream.
    pub configured: bool,
    /// The peer reports the negotiated codec.
    pub configured_codec: bool,
    /// A sink peer reports the SEID it configured (multi-endpoint selection).
    pub configured_seid: bool,
    /// The peer reports decoded SBC frames.
    pub sbc_frames: bool,
    /// The peer reports decoded PCM samples.
    pub decoded_samples: bool,
    /// A sink peer reports that it sent a delay report.
    pub delay_sent: bool,
    /// A source peer reports that it received a delay report.
    pub delay_received: bool,
    /// A source peer reports the received delay in 100 µs units.
    pub delay_100us: bool,
    /// The peer reports the encryption key size.
    pub encryption_key_size: bool,
    /// A sink peer reports the first RTP header and packet-size fields used by
    /// the source-side configuration tests.
    pub rtp_header: bool,
    /// A source peer reports its own reconfiguration result.
    pub reconfigure: bool,
}

impl Reports {
    /// No optional fields.
    pub const NONE: Self = Self {
        sdp_version: false,
        sdp_source_class: false,
        sdp_sink_class: false,
        sdp_avdtp_psm: false,
        sdp_features: false,
        configured: false,
        configured_codec: false,
        configured_seid: false,
        sbc_frames: false,
        decoded_samples: false,
        delay_sent: false,
        delay_received: false,
        delay_100us: false,
        encryption_key_size: false,
        rtp_header: false,
        reconfigure: false,
    };
}

/// Entries a peer may record in its comma-separated `events` field.
#[derive(Clone, Copy, Debug)]
pub struct Events {
    /// The stream reached Start.
    pub start: bool,
    /// The stream Suspend was accepted.
    pub suspend: bool,
    /// The stream was released or closed.
    pub close: bool,
    /// A stream was configured or reconfigured.
    pub configure: bool,
    /// The peer sent or observed Abort.
    pub abort: bool,
    /// The AVDTP signaling channel opened.
    pub signaling: bool,
    /// The AVDTP signaling channel closed.
    pub signaling_close: bool,
    /// The link encryption state changed.
    pub security: bool,
    /// A delay report crossed the link.
    pub delay: bool,
    /// A stream was reconfigured.
    pub reconfigure: bool,
    /// The peer observed the stream stopping outside Close.
    pub stream_stopped: bool,
}

impl Events {
    /// No optional events.
    pub const NONE: Self = Self {
        start: false,
        suspend: false,
        close: false,
        configure: false,
        abort: false,
        signaling: false,
        signaling_close: false,
        security: false,
        delay: false,
        reconfigure: false,
        stream_stopped: false,
    };
}

/// A live interoperability peer.
pub trait Backend {
    /// Human-readable peer name, used in assertion messages.
    const NAME: &'static str;

    /// The peer only accepts an authenticated, encrypted link before it opens
    /// A2DP, so every scenario is started with `--encrypt` and the Rust side
    /// secures the ACL first.
    const REQUIRES_LINK_ENCRYPTION: bool = false;

    /// Optional result fields the peer reports.
    const REPORTS: Reports;

    /// Optional events the peer records.
    const EVENTS: Events;

    /// The sink configuration used when our sink negotiates with a peer source.
    ///
    /// Peers differ in the SBC capabilities they advertise. A backend whose
    /// source cannot represent the narrow default can narrow our endpoint to a
    /// mutually supported configuration here.
    fn sink_config() -> SinkConfig {
        narrow_sink_config()
    }

    /// The sink configuration used by [`source_reconfigures_sink`].
    ///
    /// Peers whose source encoder only supports a particular bitpool range can
    /// override this while still accepting both sampling frequencies.
    fn reconfigure_sink_config() -> SinkConfig {
        default_reconfigure_sink_config()
    }

    /// The sink configuration used by the injected-media tests.
    fn inject_sink_config(jitter_target: u32) -> SinkConfig {
        default_inject_sink_config(jitter_target)
    }

    /// Spawns the peer and brings up an initialized stack.
    fn start(mut options: SessionOptions) -> Result<InteropSession, String> {
        if Self::REQUIRES_LINK_ENCRYPTION {
            options = options.encrypted();
        }
        InteropSession::start_with(options)
    }

    /// The Media Codec configuration used by the raw Reconfigure test.
    ///
    /// Defaults to the BTstack-compatible 4-subband configuration. A peer whose
    /// endpoint advertises a narrower capability set can override this with a
    /// configuration it validates as supported.
    fn reconfigure_config() -> SbcConfig {
        sbc_config(
            SamplingFrequency::Hz44100,
            ChannelMode::JointStereo,
            Blocks::Sixteen,
            Subbands::Four,
            AllocationMethod::Loudness,
        )
    }

    /// The AVDTP error the peer returns for the invalid SetConfiguration used
    /// by [`session_observes_set_configuration_rejection`], when it validates
    /// the codec parameters.
    fn set_configuration_rejection() -> Option<avdtp::ProtocolError> {
        None
    }

    /// The AVDTP error the peer returns for the invalid Reconfigure used by
    /// [`session_observes_reconfigure_rejection`], when it validates the
    /// capability categories.
    fn reconfigure_rejection() -> Option<avdtp::ProtocolError> {
        None
    }
}

/// Generates the live tests a backend supports.
///
/// Tests for unsupported features are intentionally omitted rather than
/// silently passing; each backend's module documentation records the gaps.
macro_rules! suite_tests {
    (
        backend = $backend:ty;
        ignore = $ignore:literal;
        $( $name:ident => $func:ident ),* $(,)?
    ) => {
        $(
            #[test]
            #[ignore = $ignore]
            fn $name() {
                $crate::support::interop_suite::$func::<$backend>();
            }
        )*
    };
}
pub(crate) use suite_tests;

// ---------------------------------------------------------------------------
// Session helpers
// ---------------------------------------------------------------------------

const CONNECT_TIMEOUT: StdDuration = StdDuration::from_secs(10);
const STREAM_TIMEOUT: StdDuration = StdDuration::from_secs(20);
/// Long enough for a peer whose scenario only finishes at its configured
/// deadline (the Zephyr `signaling` scenario does this when no media is sent).
const FINISH_TIMEOUT: StdDuration = StdDuration::from_secs(35);

fn finish_peer(session: &mut InteropSession) -> PeerOutcome {
    session
        .peer
        .finish(FINISH_TIMEOUT)
        .expect("peer should finish")
}

fn require_success(outcome: &PeerOutcome) {
    outcome
        .require_success()
        .expect("the peer should report success");
}

/// Starts a source and drives it to Streaming.
///
/// `secure` forces the encrypted startup path even for peers that do not
/// require it. Peers with [`Backend::REQUIRES_LINK_ENCRYPTION`] always take it.
/// The returned handle is `Some` only when the link was secured, because the
/// encrypted path consumes the link's `Connected` event.
fn start_source<B: Backend>(
    mut session: InteropSession,
    config: SourceConfig,
    secure: bool,
) -> Result<(InteropSession, A2dpSource, Option<ConnHandle>), String> {
    let secure = secure || B::REQUIRES_LINK_ENCRYPTION;
    let handle = if secure {
        Some(connect_encrypted(
            &mut session.link,
            &session.clock,
            PEER_ADDR,
            CONNECT_TIMEOUT,
        )?)
    } else {
        None
    };

    session
        .peer
        .signal_rust_ready()
        .map_err(|error| format!("signal rust ready: {error}"))?;
    let mut source =
        A2dpSource::new(config).map_err(|error| format!("create source: {error:?}"))?;
    let now = session.clock.now();
    source
        .connect(now, PEER_ADDR)
        .map_err(|error| format!("start source: {error:?}"))?;
    match handle {
        Some(handle) => source
            .handle_core_event(
                now,
                A2dpInput::Connected {
                    handle,
                    addr: PEER_ADDR,
                },
            )
            .map_err(|error| format!("deliver connected event: {error:?}"))?,
        None => session
            .link
            .stack
            .connect(now, PEER_ADDR)
            .map_err(|error| format!("page the peer: {error:?}"))?,
    }

    wait_source_streaming(
        &mut session.link,
        &mut source,
        &session.clock,
        STREAM_TIMEOUT,
    )?;
    Ok((session, source, handle))
}

/// Starts a source that skips SDP and opens AVDTP directly on the ACL link.
fn start_direct_source<B: Backend>(
    mut session: InteropSession,
    config: SourceConfig,
) -> Result<(InteropSession, A2dpSource, Option<ConnHandle>), String> {
    session
        .peer
        .signal_rust_ready()
        .map_err(|error| format!("signal rust ready: {error}"))?;

    let (handle, secured) = if B::REQUIRES_LINK_ENCRYPTION {
        (
            connect_encrypted(
                &mut session.link,
                &session.clock,
                PEER_ADDR,
                CONNECT_TIMEOUT,
            )?,
            true,
        )
    } else {
        (
            page_peer(&mut session.link, &session.clock, CONNECT_TIMEOUT)?,
            false,
        )
    };

    let mut source =
        A2dpSource::new(config).map_err(|error| format!("create source: {error:?}"))?;
    source
        .connect_direct(session.clock.now(), handle, PEER_ADDR)
        .map_err(|error| format!("connect directly: {error:?}"))?;
    wait_source_streaming(
        &mut session.link,
        &mut source,
        &session.clock,
        STREAM_TIMEOUT,
    )?;
    Ok((session, source, secured.then_some(handle)))
}

/// Starts a sink against a passive peer source.
///
/// `direct` skips SDP. `secure` forces the encrypted startup path even for
/// peers that do not require it. Peers with
/// [`Backend::REQUIRES_LINK_ENCRYPTION`] always secure the link first and the
/// consumed `Connected` event is re-delivered.
fn start_sink<B: Backend>(
    mut session: InteropSession,
    config: SinkConfig,
    direct: bool,
    secure: bool,
) -> Result<(InteropSession, A2dpSink, Vec<A2dpEvent>, Option<ConnHandle>), String> {
    let secure = secure || B::REQUIRES_LINK_ENCRYPTION;
    let mut events = Vec::new();
    let mut handle = None;

    if secure {
        let secured = connect_encrypted(
            &mut session.link,
            &session.clock,
            PEER_ADDR,
            CONNECT_TIMEOUT,
        )?;
        handle = Some(secured);
        session
            .peer
            .signal_rust_ready()
            .map_err(|error| format!("signal rust ready: {error}"))?;

        let mut sink = A2dpSink::new(config).map_err(|error| format!("create sink: {error:?}"))?;
        let now = session.clock.now();
        if direct {
            sink.connect_direct(now, secured, PEER_ADDR)
                .map_err(|error| format!("connect directly: {error:?}"))?;
        } else {
            sink.connect(now, PEER_ADDR)
                .map_err(|error| format!("start sink: {error:?}"))?;
            sink.handle_core_event(
                now,
                A2dpInput::Connected {
                    handle: secured,
                    addr: PEER_ADDR,
                },
            )
            .map_err(|error| format!("deliver connected event: {error:?}"))?;
        }
        let initial =
            wait_sink_streaming(&mut session.link, &mut sink, &session.clock, STREAM_TIMEOUT)?;
        events.extend(initial);
        return Ok((session, sink, events, handle));
    }

    if direct {
        session
            .peer
            .signal_rust_ready()
            .map_err(|error| format!("signal rust ready: {error}"))?;
        let page = page_peer(&mut session.link, &session.clock, CONNECT_TIMEOUT)?;
        let mut sink = A2dpSink::new(config).map_err(|error| format!("create sink: {error:?}"))?;
        sink.connect_direct(session.clock.now(), page, PEER_ADDR)
            .map_err(|error| format!("connect directly: {error:?}"))?;
        let initial =
            wait_sink_streaming(&mut session.link, &mut sink, &session.clock, STREAM_TIMEOUT)?;
        events.extend(initial);
        return Ok((session, sink, events, handle));
    }

    let mut sink = A2dpSink::new(config).map_err(|error| format!("create sink: {error:?}"))?;
    let now = session.clock.now();
    sink.connect(now, PEER_ADDR)
        .map_err(|error| format!("start sink: {error:?}"))?;
    session
        .link
        .stack
        .connect(now, PEER_ADDR)
        .map_err(|error| format!("page the peer: {error:?}"))?;
    session
        .peer
        .signal_rust_ready()
        .map_err(|error| format!("signal rust ready: {error}"))?;
    let initial =
        wait_sink_streaming(&mut session.link, &mut sink, &session.clock, STREAM_TIMEOUT)?;
    events.extend(initial);
    Ok((session, sink, events, handle))
}

/// Puts a sink into listening state for a peer-initiated connection.
fn listen_sink<B: Backend>(
    mut session: InteropSession,
    config: SinkConfig,
) -> Result<(InteropSession, A2dpSink, Vec<A2dpEvent>), String> {
    if B::REQUIRES_LINK_ENCRYPTION {
        session.link.answer_security(true);
    }
    let mut sink = A2dpSink::new(config).map_err(|error| format!("create sink: {error:?}"))?;
    sink.listen(session.clock.now())
        .map_err(|error| format!("listen for a stream: {error:?}"))?;
    session
        .peer
        .signal_rust_ready()
        .map_err(|error| format!("signal rust ready: {error}"))?;
    let events = wait_sink_streaming(&mut session.link, &mut sink, &session.clock, STREAM_TIMEOUT)?;
    Ok((session, sink, events))
}

/// Pages a peer for a raw AVDTP session (no A2DP facade).
fn page_for_session<B: Backend>(session: &mut InteropSession) -> Result<ConnHandle, String> {
    session
        .peer
        .signal_rust_ready()
        .map_err(|error| format!("signal rust ready: {error}"))?;
    if B::REQUIRES_LINK_ENCRYPTION {
        connect_encrypted(
            &mut session.link,
            &session.clock,
            PEER_ADDR,
            CONNECT_TIMEOUT,
        )
    } else {
        page_peer(&mut session.link, &session.clock, CONNECT_TIMEOUT)
    }
}

/// Produces `target` packets from a source, then services the link long enough
/// to flush queued media to the peer.
fn stream_source_packets(
    session: &mut InteropSession,
    source: &mut A2dpSource,
    target: u32,
) -> u32 {
    let mut phase = 0u32;
    let deadline = StdInstant::now() + STREAM_TIMEOUT;
    while u32::from(source.sequence()) < target && !session.link.is_closed() {
        let now = session.clock.now();
        pump_source(&mut session.link, source, now).expect("pump source");
        fill_pcm(source, &mut phase);
        send_media(&mut session.link, source).expect("send media");
        if StdInstant::now() >= deadline {
            break;
        }
    }
    drain_source(session, source, StdDuration::from_secs(2));
    u32::from(source.sequence())
}

/// Services a source while queued media drains.
fn drain_source(session: &mut InteropSession, source: &mut A2dpSource, duration: StdDuration) {
    let grace = StdInstant::now() + duration;
    while StdInstant::now() < grace && !session.link.is_closed() {
        let now = session.clock.now();
        pump_source(&mut session.link, source, now).expect("drain source");
    }
}

/// Reports a 1500 (100 µs) delay from our sink once it is streaming, when the
/// peer is known to consume delay reports.
fn maybe_report_delay<B: Backend>(
    sink: &mut A2dpSink,
    now: Instant,
    events: &[A2dpEvent],
    delay_sent: &mut bool,
    delay_available: &mut bool,
) {
    if !B::REPORTS.delay_received || *delay_sent || !*delay_available {
        return;
    }
    if !events
        .iter()
        .any(|event| matches!(event, A2dpEvent::Streaming { .. }))
    {
        return;
    }
    match sink.report_delay(now, 1500) {
        Ok(()) => *delay_sent = true,
        Err(bt_classic_a2dp::Error::WouldBlock) => {}
        Err(bt_classic_a2dp::Error::Unsupported) => *delay_available = false,
        Err(error) => panic!("delay report failed: {error:?}"),
    }
}

/// Pumps a streaming sink until it has received `target` media packets, then
/// drains in-flight packets. Returns the non-silent sample count and whether a
/// delay report was sent.
fn run_sink<B: Backend>(
    session: &mut InteropSession,
    sink: &mut A2dpSink,
    events: &mut Vec<A2dpEvent>,
    target: u32,
) -> (u64, bool, bool) {
    let mut pcm = [0i16; 2048];
    let mut non_silent = 0u64;
    let mut delay_sent = false;
    let mut delay_available = true;
    let deadline = StdInstant::now() + STREAM_TIMEOUT;
    while StdInstant::now() < deadline {
        let now = session.clock.now();
        pump_sink_recording(&mut session.link, sink, now, events).expect("pump sink");
        maybe_report_delay::<B>(sink, now, events, &mut delay_sent, &mut delay_available);
        let read = sink.read_pcm(&mut pcm);
        non_silent += pcm[..read].iter().filter(|sample| **sample != 0).count() as u64;
        if sink.stats().received >= target || session.link.is_closed() {
            break;
        }
    }

    let grace = StdInstant::now() + StdDuration::from_secs(2);
    while StdInstant::now() < grace && !session.link.is_closed() {
        let now = session.clock.now();
        pump_sink_recording(&mut session.link, sink, now, events).expect("drain sink");
        maybe_report_delay::<B>(sink, now, events, &mut delay_sent, &mut delay_available);
        let read = sink.read_pcm(&mut pcm);
        non_silent += pcm[..read].iter().filter(|sample| **sample != 0).count() as u64;
    }
    (non_silent, delay_sent, delay_available)
}

fn assert_configured_codec<B: Backend>(outcome: &PeerOutcome, codec: &str) {
    if B::REPORTS.configured_codec {
        assert_eq!(
            outcome.text("configured_codec"),
            Some(codec),
            "{} configured the wrong codec: {:?}",
            B::NAME,
            outcome.text("error")
        );
    }
}

fn assert_streaming<B: Backend>(outcome: &PeerOutcome) {
    assert_eq!(
        outcome.text("streaming"),
        Some("true"),
        "{} did not reach Streaming: {:?}",
        B::NAME,
        outcome.text("error")
    );
}

fn assert_valid<B: Backend>(outcome: &PeerOutcome) {
    assert!(
        outcome.bool("valid").expect("valid field"),
        "{} rejected the RTP stream: {:?}",
        B::NAME,
        outcome.text("error")
    );
}

fn assert_sink_media<B: Backend>(outcome: &PeerOutcome, produced: u32) {
    let received = outcome.u32("rtp_packets").expect("rtp_packets field");
    assert!(
        received >= produced.saturating_sub(10),
        "{} received {received} of {produced} produced packets",
        B::NAME
    );
    if B::REPORTS.sbc_frames {
        assert!(
            outcome.u32("sbc_frames").expect("sbc_frames field") > 0,
            "{} decoded no SBC frames",
            B::NAME
        );
    }
    if B::REPORTS.decoded_samples {
        assert!(
            outcome
                .u32("decoded_samples")
                .expect("decoded_samples field")
                > 0,
            "{} decoded no PCM samples",
            B::NAME
        );
    }
}

fn assert_source_media<B: Backend>(outcome: &PeerOutcome) {
    let sent = outcome.u32("packets_sent").expect("packets_sent field");
    assert!(
        sent >= PACKETS.saturating_sub(10),
        "{} sent only {sent} packets",
        B::NAME
    );
}

fn assert_encrypted_outcome<B: Backend>(outcome: &PeerOutcome) {
    assert!(
        outcome.bool("encrypted").expect("encrypted field"),
        "{} did not observe an encrypted link: {:?}",
        B::NAME,
        outcome.text("error")
    );
    if B::REPORTS.encryption_key_size {
        assert_eq!(
            outcome
                .u32("encryption_key_size")
                .expect("encryption_key_size field"),
            16,
            "{} reported an unexpected key size",
            B::NAME
        );
    }
    if B::EVENTS.security {
        let events = outcome.text("events").unwrap_or_default();
        assert!(
            event_count(events, "encryption") >= 1 || event_count(events, "encrypted") >= 1,
            "{} did not report an encryption change: `{events}`",
            B::NAME
        );
    }
}

fn assert_delay_received<B: Backend>(outcome: &PeerOutcome) {
    assert!(
        outcome
            .bool("delay_received")
            .expect("delay_received field"),
        "{} did not receive the delay report",
        B::NAME
    );
    if B::REPORTS.delay_100us {
        assert_eq!(
            outcome.u32("delay_100us").expect("delay_100us field"),
            1500,
            "{} reported the wrong delay",
            B::NAME
        );
    }
}

// ---------------------------------------------------------------------------
// Source → peer sink
// ---------------------------------------------------------------------------

/// Our source streams to the peer sink.
pub fn source_streams_to_sink<B: Backend>() {
    let session =
        B::start(SessionOptions::new(PeerRole::Sink, PeerScenario::Stream)).expect("start peer");
    let (mut session, mut source, _) =
        start_source::<B>(session, SourceConfig::default(), false).expect("source should start");

    let produced = stream_source_packets(&mut session, &mut source, PACKETS);
    let outcome = finish_peer(&mut session);
    require_success(&outcome);

    if B::REPORTS.sdp_version {
        assert_eq!(
            outcome.text("sdp_version"),
            Some("1.3"),
            "{} did not resolve our Audio Source record: {:?}",
            B::NAME,
            outcome.text("sdp_error")
        );
    }
    if B::REPORTS.sdp_source_class {
        assert!(
            outcome
                .bool("sdp_source_class")
                .expect("sdp_source_class field"),
            "our record does not advertise the Audio Source service class"
        );
    }
    if B::REPORTS.sdp_sink_class {
        assert!(
            !outcome
                .bool("sdp_sink_class")
                .expect("sdp_sink_class field"),
            "our Audio Source record also advertises the Audio Sink class"
        );
    }
    if B::REPORTS.sdp_avdtp_psm {
        assert_eq!(
            outcome.u32("sdp_avdtp_psm").expect("sdp_avdtp_psm field"),
            0x0019,
            "our Audio Source record advertises the wrong AVDTP PSM"
        );
    }
    if B::REPORTS.sdp_features {
        let features = outcome.u32("sdp_features").expect("sdp_features field");
        assert!(
            features & 0x0001 != 0,
            "our Audio Source record does not advertise the Player feature: 0x{features:04x}"
        );
    }

    assert_configured_codec::<B>(&outcome, "sbc");
    assert_streaming::<B>(&outcome);
    assert_valid::<B>(&outcome);
    assert_sink_media::<B>(&outcome, produced);
    assert!(
        produced >= PACKETS - 10,
        "source produced only {produced} packets"
    );

    if B::REPORTS.delay_sent {
        assert!(
            outcome.bool("delay_sent").expect("delay_sent field"),
            "{} sink did not send a delay report",
            B::NAME
        );
        assert_eq!(
            source.last_delay(),
            1500,
            "our source did not receive the peer's delay report"
        );
    }
    if B::REPORTS.rtp_header {
        assert_eq!(
            outcome
                .u32("first_payload_type")
                .expect("first_payload_type field"),
            96,
            "the default RTP payload type changed"
        );
        assert_eq!(
            outcome.u32("first_ssrc").expect("first_ssrc field"),
            0x1234_5678,
            "the default SSRC changed"
        );
        assert_eq!(
            outcome.u32("first_sequence").expect("first_sequence field"),
            0,
            "the default initial sequence changed"
        );
        assert_eq!(
            outcome
                .u32("first_timestamp")
                .expect("first_timestamp field"),
            0,
            "the default initial timestamp changed"
        );
    }
}

/// Our source streams to the peer sink over an encrypted link.
pub fn source_streams_to_encrypted_sink<B: Backend>() {
    let session = B::start(SessionOptions::new(PeerRole::Sink, PeerScenario::Stream).encrypted())
        .expect("start peer");
    let (mut session, mut source, handle) =
        start_source::<B>(session, SourceConfig::default(), true).expect("source should start");
    let handle = handle.expect("the link should be secured");

    let security = session.link.stack.security(handle).expect("security state");
    assert!(
        security.authenticated,
        "link is not authenticated: {security:?}"
    );
    assert!(security.encrypted, "link is not encrypted: {security:?}");
    assert_eq!(security.key_size, 16, "unexpected key size: {security:?}");

    let produced = stream_source_packets(&mut session, &mut source, PACKETS);
    assert!(
        session
            .link
            .stack
            .security(handle)
            .is_some_and(|state| state.encrypted),
        "the link stopped being encrypted while streaming"
    );

    let outcome = finish_peer(&mut session);
    require_success(&outcome);

    assert_encrypted_outcome::<B>(&outcome);
    assert_configured_codec::<B>(&outcome, "sbc");
    assert_streaming::<B>(&outcome);
    assert_valid::<B>(&outcome);
    assert_sink_media::<B>(&outcome, produced);
}

/// Our source retries after the peer reports that the link must be secured.
pub fn source_retries_after_security_required<B: Backend>() {
    let mut session =
        B::start(SessionOptions::new(PeerRole::Sink, PeerScenario::Stream).encrypted())
            .expect("start peer");
    session.peer.signal_rust_ready().expect("signal rust ready");

    let config = SourceConfig {
        avdtp: SessionConfig {
            security: SecurityRequirements {
                authentication: true,
                encryption: true,
                ..SecurityRequirements::NONE
            },
            ..SessionConfig::default()
        },
        ..SourceConfig::default()
    };
    let mut source = A2dpSource::new(config).expect("create source");
    source
        .connect(session.clock.now(), PEER_ADDR)
        .expect("start source");
    session
        .link
        .stack
        .connect(session.clock.now(), PEER_ADDR)
        .expect("page the peer");

    // SDP succeeds, then AVDTP signaling is blocked until the link is secured.
    let mut events = Vec::new();
    let deadline = StdInstant::now() + StdDuration::from_secs(10);
    let mut handle = None;
    while StdInstant::now() < deadline {
        let now = session.clock.now();
        pump_source_recording(&mut session.link, &mut source, now, &mut events)
            .expect("pump source");
        if let Some(required) = events.iter().rev().find_map(|event| match event {
            A2dpEvent::SecurityRequired { handle, .. } => Some(*handle),
            _ => None,
        }) {
            handle = Some(required);
            break;
        }
        assert!(
            !session.link.is_closed(),
            "peer closed the transport before reporting SecurityRequired"
        );
    }
    let handle = handle.expect("source never reported SecurityRequired");
    assert_eq!(source.state(), SourceState::WaitingForSecurity);

    secure_link(&mut session.link, &session.clock, handle, CONNECT_TIMEOUT)
        .expect("the link should authenticate and encrypt");
    let security = session.link.stack.security(handle).expect("security state");
    assert!(security.authenticated, "link is not authenticated");
    assert!(security.encrypted, "link is not encrypted");

    source
        .handle_core_event(
            session.clock.now(),
            A2dpInput::SecurityState {
                handle,
                state: security,
            },
        )
        .expect("deliver the security state");

    wait_source_streaming(
        &mut session.link,
        &mut source,
        &session.clock,
        STREAM_TIMEOUT,
    )
    .expect("source should reach Streaming after the security retry");

    let mut phase = 0u32;
    let mut produced = 0u32;
    let deadline = StdInstant::now() + STREAM_TIMEOUT;
    while produced < PACKETS {
        let now = session.clock.now();
        pump_source(&mut session.link, &mut source, now).expect("pump source");
        fill_pcm(&mut source, &mut phase);
        if send_media(&mut session.link, &mut source).expect("send media") {
            produced += 1;
        }
        if session.link.is_closed() || StdInstant::now() >= deadline {
            break;
        }
    }
    drain_source(&mut session, &mut source, StdDuration::from_secs(1));

    let outcome = finish_peer(&mut session);
    require_success(&outcome);
    assert_configured_codec::<B>(&outcome, "sbc");
    assert_streaming::<B>(&outcome);
    assert_valid::<B>(&outcome);
    assert_encrypted_outcome::<B>(&outcome);
    let received = outcome.u32("rtp_packets").expect("rtp_packets field");
    assert!(
        received >= produced.saturating_sub(10),
        "{} received {received} of {produced} produced packets",
        B::NAME
    );
}

/// Our source suspends, resumes, and closes against the peer sink.
pub fn source_suspend_resume_and_close<B: Backend>() {
    let session =
        B::start(SessionOptions::new(PeerRole::Sink, PeerScenario::Lifecycle)).expect("start peer");
    let (mut session, mut source, _) =
        start_source::<B>(session, SourceConfig::default(), false).expect("source should start");

    let mut phase = 0u32;
    let mut stream_packets = 0u32;
    while stream_packets < PACKETS / 2 {
        let now = session.clock.now();
        pump_source(&mut session.link, &mut source, now).expect("pump source");
        fill_pcm(&mut source, &mut phase);
        send_media(&mut session.link, &mut source).expect("send media");
        stream_packets = u32::from(source.sequence());
    }

    source.suspend(session.clock.now()).expect("suspend stream");
    wait_source_state(
        &mut session.link,
        &mut source,
        &session.clock,
        SourceState::Suspended,
        CONNECT_TIMEOUT,
    )
    .expect("source should suspend");

    let quiet = StdInstant::now() + StdDuration::from_millis(200);
    while StdInstant::now() < quiet {
        let now = session.clock.now();
        pump_source(&mut session.link, &mut source, now).expect("pump suspended source");
    }

    source.resume(session.clock.now()).expect("resume stream");
    wait_source_streaming(
        &mut session.link,
        &mut source,
        &session.clock,
        CONNECT_TIMEOUT,
    )
    .expect("source should resume");

    while stream_packets < PACKETS {
        let now = session.clock.now();
        pump_source(&mut session.link, &mut source, now).expect("pump source");
        fill_pcm(&mut source, &mut phase);
        send_media(&mut session.link, &mut source).expect("send media");
        stream_packets = u32::from(source.sequence());
    }

    source.close(session.clock.now()).expect("close stream");
    let close_window = StdInstant::now() + StdDuration::from_millis(500);
    while StdInstant::now() < close_window {
        let now = session.clock.now();
        pump_source(&mut session.link, &mut source, now).expect("pump close");
    }
    let _ = source.disconnect(session.clock.now());
    let finish_window = StdInstant::now() + StdDuration::from_millis(500);
    while StdInstant::now() < finish_window {
        let now = session.clock.now();
        pump_source(&mut session.link, &mut source, now).expect("pump disconnect");
        if session.link.is_closed() {
            break;
        }
    }

    let outcome = finish_peer(&mut session);
    require_success(&outcome);

    let events = outcome.text("events").unwrap_or_default();
    assert!(
        event_count(events, "start") >= 2,
        "{} saw {} Start transitions, expected two: `{events}`",
        B::NAME,
        event_count(events, "start")
    );
    assert!(
        event_count(events, "suspend") >= 1,
        "{} saw no Suspend transition: `{events}`",
        B::NAME
    );
    assert!(
        event_count(events, "close") >= 1,
        "{} saw no Close transition: `{events}`",
        B::NAME
    );
    let received = outcome.u32("rtp_packets").expect("rtp_packets field");
    assert!(
        received >= PACKETS - 10,
        "{} received only {received} packets",
        B::NAME
    );
}

/// Our source skips SDP and connects directly to the peer sink.
pub fn source_connects_directly_to_sink<B: Backend>() {
    let session =
        B::start(SessionOptions::new(PeerRole::Sink, PeerScenario::Stream)).expect("start peer");
    let (mut session, mut source, _) =
        start_direct_source::<B>(session, SourceConfig::default()).expect("source should start");

    // `connect_direct` skips SDP, so the endpoint information comes from the
    // live AVDTP Discover and GetAllCapabilities exchange.
    let stream = source.session().stream().expect("active stream");
    let remote = source
        .session()
        .remote_sep(stream.remote_seid)
        .expect("cached remote endpoint");
    assert!(remote.has_capabilities, "no capabilities cached");
    assert!(remote.contains_category(0x01), "Media Transport missing");
    assert!(remote.contains_category(0x07), "Media Codec missing");
    if B::REPORTS.delay_sent {
        assert!(
            remote.contains_category(0x08),
            "GetAllCapabilities did not return Delay Reporting"
        );
    }

    let produced = stream_source_packets(&mut session, &mut source, PACKETS);
    let outcome = finish_peer(&mut session);
    require_success(&outcome);
    assert_configured_codec::<B>(&outcome, "sbc");
    assert_streaming::<B>(&outcome);
    assert_valid::<B>(&outcome);
    let received = outcome.u32("rtp_packets").expect("rtp_packets field");
    assert!(
        received >= produced.saturating_sub(10),
        "{} received {received} of {produced} packets",
        B::NAME
    );
}

/// Our source skips an incompatible endpoint on the peer sink.
pub fn source_skips_incompatible_endpoint<B: Backend>() {
    let session = B::start(
        SessionOptions::new(PeerRole::Sink, PeerScenario::MultiEndpoint)
            .packets(20)
            .duration(StdDuration::from_secs(20)),
    )
    .expect("start peer");
    // The peer exposes an AAC sink endpoint before its SBC endpoint. Our source
    // must discover past the AAC endpoint and configure the SBC one.
    let (mut session, mut source, _) =
        start_source::<B>(session, SourceConfig::default(), false).expect("source should start");

    let produced = stream_source_packets(&mut session, &mut source, 20);
    let outcome = finish_peer(&mut session);
    require_success(&outcome);

    assert_configured_codec::<B>(&outcome, "sbc");
    assert_streaming::<B>(&outcome);
    assert_valid::<B>(&outcome);
    if B::REPORTS.configured_seid {
        assert_eq!(
            outcome
                .u32("configured_seid")
                .expect("configured_seid field"),
            2,
            "the source did not skip the AAC endpoint"
        );
    }
    let received = outcome.u32("rtp_packets").expect("rtp_packets field");
    assert!(
        received >= produced.saturating_sub(10),
        "{} received {received} of {produced} packets",
        B::NAME
    );
    if B::REPORTS.sbc_frames {
        assert!(
            outcome.u32("sbc_frames").expect("sbc_frames field") > 0,
            "{} decoded no SBC frames",
            B::NAME
        );
    }
}

/// Our source applies RTP header configuration knobs to a sink that reports
/// them.
pub fn source_applies_rtp_header_configuration<B: Backend>() {
    let config = SourceConfig {
        payload_type: 104,
        ssrc: 0xDEAD_BEEF,
        initial_sequence: 500,
        initial_timestamp: 0x0100_0000,
        frames_per_packet: 2,
        ..SourceConfig::default()
    };

    let mut harness = SourceHarness::start(
        PeerScenario::Stream,
        config,
        30,
        false,
        B::REQUIRES_LINK_ENCRYPTION,
    )
    .expect("source should start");
    harness.run_to(30).expect("source should stream");
    harness
        .drain(StdDuration::from_secs(1))
        .expect("drain source");
    let outcome = harness.finish().expect("peer should finish");
    require_success(&outcome);

    assert_eq!(outcome.text("configured"), Some("true"));
    assert_eq!(outcome.text("streaming"), Some("true"));
    assert_valid::<B>(&outcome);
    assert_eq!(
        outcome.u32("first_sequence").expect("first_sequence field"),
        500
    );
    assert_eq!(
        outcome
            .u32("first_timestamp")
            .expect("first_timestamp field"),
        0x0100_0000
    );
    assert_eq!(
        outcome.u32("first_ssrc").expect("first_ssrc field"),
        0xDEAD_BEEF
    );
    assert_eq!(
        outcome
            .u32("first_payload_type")
            .expect("first_payload_type field"),
        104
    );
    assert_eq!(outcome.u32("first_frames").expect("first_frames field"), 2);
    assert_eq!(
        outcome
            .u32("max_frames_per_packet")
            .expect("max_frames_per_packet field"),
        2
    );
}

/// Our source constrains RTP packets to `max_media_packet`.
pub fn source_limits_media_packet_size<B: Backend>() {
    let codec = sbc_config(
        SamplingFrequency::Hz44100,
        ChannelMode::JointStereo,
        Blocks::Sixteen,
        Subbands::Eight,
        AllocationMethod::Loudness,
    );
    let mut config = source_config_for(codec);
    config.frames_per_packet = 8;
    config.max_media_packet = 200;

    let mut harness = SourceHarness::start(
        PeerScenario::Stream,
        config,
        20,
        false,
        B::REQUIRES_LINK_ENCRYPTION,
    )
    .expect("source should start");
    harness.run_to(20).expect("source should stream");
    let frame_len = harness
        .source
        .codec()
        .expect("negotiated codec")
        .sbc
        .frame_len();
    let expected_frames = (200 - 13) / frame_len;
    let expected_frames = expected_frames.clamp(1, 8) as u32;
    harness
        .drain(StdDuration::from_secs(1))
        .expect("drain source");
    let outcome = harness.finish().expect("peer should finish");
    require_success(&outcome);

    assert_valid::<B>(&outcome);
    assert!(
        outcome.u32("max_rtp_size").expect("max_rtp_size field") <= 200,
        "the source emitted a packet larger than max_media_packet"
    );
    assert_eq!(
        outcome
            .u32("max_frames_per_packet")
            .expect("max_frames_per_packet field"),
        expected_frames,
        "max_media_packet did not constrain the packet to {expected_frames} frames"
    );
}

/// Our source advertises a media flush timeout on the AVDTP media channel.
pub fn source_advertises_a_media_flush_timeout<B: Backend>() {
    let config = SourceConfig {
        avdtp: SessionConfig {
            media_flush_timeout: Some(150),
            ..SessionConfig::default()
        },
        ..SourceConfig::default()
    };

    let mut harness = SourceHarness::start(
        PeerScenario::Stream,
        config,
        20,
        false,
        B::REQUIRES_LINK_ENCRYPTION,
    )
    .expect("source should start");
    let cid = harness.source.media_cid().expect("media channel");
    let info = harness
        .session
        .link
        .stack
        .l2cap_channel(cid)
        .expect("media channel info");
    assert_eq!(
        info.flush_timeout,
        Some(150),
        "the media channel did not carry the configured flush timeout"
    );

    harness.run_to(20).expect("source should stream");
    harness
        .drain(StdDuration::from_secs(1))
        .expect("drain source");
    let outcome = harness.finish().expect("peer should finish");
    require_success(&outcome);
    assert_eq!(outcome.text("configured"), Some("true"));
    assert_eq!(outcome.text("streaming"), Some("true"));
    assert_valid::<B>(&outcome);
}

/// Our source reports PCM underrun and overrun against a peer sink.
pub fn source_reports_pcm_underrun_and_overrun<B: Backend>() {
    let session = B::start(SessionOptions::new(PeerRole::Sink, PeerScenario::Lifecycle).packets(8))
        .expect("start peer");
    let (mut session, mut source, _) =
        start_source::<B>(session, SourceConfig::default(), false).expect("source should start");

    let mut phase = 0u32;
    let mut sent = 0u32;
    while sent < 10 {
        let now = session.clock.now();
        pump_source(&mut session.link, &mut source, now).expect("pump source");
        fill_pcm(&mut source, &mut phase);
        if send_media(&mut session.link, &mut source).expect("send media") {
            sent += 1;
        }
    }

    // Stop feeding PCM. The source must report the empty ring exactly as a
    // PcmUnderrun rather than silently producing silence.
    let mut events = Vec::new();
    let deadline = StdInstant::now() + StdDuration::from_secs(2);
    while !events
        .iter()
        .any(|event| matches!(event, A2dpEvent::PcmUnderrun { .. }))
    {
        assert!(
            StdInstant::now() < deadline,
            "source never reported a PCM underrun"
        );
        let now = session.clock.now();
        pump_source_recording(&mut session.link, &mut source, now, &mut events)
            .expect("pump source");
        let _ = source.poll_media();
    }

    let oversized = vec![0i16; bt_classic_a2dp::source::DEFAULT_PCM_SAMPLES + 4];
    let written = source.write_pcm(&oversized).expect("write PCM");
    assert!(
        written < oversized.len(),
        "the PCM ring accepted every sample"
    );
    let now = session.clock.now();
    pump_source_recording(&mut session.link, &mut source, now, &mut events).expect("pump source");
    assert!(
        events
            .iter()
            .any(|event| matches!(event, A2dpEvent::PcmOverrun { .. })),
        "source never reported a PCM overrun: {events:?}"
    );

    source.close(session.clock.now()).expect("close stream");
    let close_window = StdInstant::now() + StdDuration::from_millis(500);
    while StdInstant::now() < close_window {
        let now = session.clock.now();
        pump_source(&mut session.link, &mut source, now).expect("pump close");
    }
    let _ = source.disconnect(session.clock.now());
    let finish_window = StdInstant::now() + StdDuration::from_secs(1);
    while StdInstant::now() < finish_window && !session.link.is_closed() {
        let now = session.clock.now();
        pump_source(&mut session.link, &mut source, now).expect("pump disconnect");
    }

    let outcome = finish_peer(&mut session);
    require_success(&outcome);
    assert_configured_codec::<B>(&outcome, "sbc");
    if B::EVENTS.start {
        let peer_events = outcome.text("events").unwrap_or_default();
        assert!(
            event_count(peer_events, "start") >= 1,
            "{} did not start the stream: `{peer_events}`",
            B::NAME
        );
    }
}

// ---------------------------------------------------------------------------
// Peer source → our sink
// ---------------------------------------------------------------------------

/// Our sink connects to a passive peer source.
pub fn sink_connects_to_source<B: Backend>() {
    let session = B::start(SessionOptions::new(
        PeerRole::Source,
        PeerScenario::Acceptor,
    ))
    .expect("start peer");
    let (mut session, mut sink, mut events, _) =
        start_sink::<B>(session, B::sink_config(), false, false).expect("sink should start");

    let (non_silent, delay_sent, delay_available) =
        run_sink::<B>(&mut session, &mut sink, &mut events, PACKETS);
    let stats = sink.stats();
    let outcome = finish_peer(&mut session);
    require_success(&outcome);

    assert_eq!(outcome.text("configured"), Some("true"));
    assert_configured_codec::<B>(&outcome, "sbc");
    assert_source_media::<B>(&outcome);
    assert_eq!(stats.malformed, 0, "sink rejected malformed media");
    assert_eq!(stats.lost, 0, "sink reported lost media: {stats:?}");
    assert!(
        stats.received >= PACKETS - 10,
        "sink received only {} packets: {stats:?}",
        stats.received
    );
    assert!(non_silent > 0, "the sink decoded only silence: {stats:?}");
    assert!(
        events
            .iter()
            .any(|event| matches!(event, A2dpEvent::Streaming { .. })),
        "sink saw no Streaming event: {events:?}"
    );
    if B::EVENTS.start {
        let peer_events = outcome.text("events").unwrap_or_default();
        assert!(
            event_count(peer_events, "start") >= 1,
            "{} did not start the stream: `{peer_events}`",
            B::NAME
        );
    }
    if B::EVENTS.configure {
        let peer_events = outcome.text("events").unwrap_or_default();
        assert!(
            event_count(peer_events, "configure") >= 1,
            "{} did not configure a stream: `{peer_events}`",
            B::NAME
        );
    }
    if B::REPORTS.sdp_version {
        if let Some(version) = outcome.text("sdp_version") {
            assert_eq!(
                version,
                "1.3",
                "{} did not resolve our Audio Sink record through SDP",
                B::NAME
            );
        }
    }
    if B::REPORTS.delay_received {
        assert!(
            delay_sent || !delay_available,
            "our sink did not send a delay report"
        );
        if delay_sent {
            assert_delay_received::<B>(&outcome);
        }
    }
}

/// A peer source streams to our listening sink.
pub fn source_streams_to_listening_sink<B: Backend>() {
    let session = B::start(SessionOptions::new(PeerRole::Source, PeerScenario::Stream).incoming())
        .expect("start peer");
    let (mut session, mut sink, mut events) =
        listen_sink::<B>(session, B::sink_config()).expect("sink should listen");

    let (non_silent, delay_sent, delay_available) =
        run_sink::<B>(&mut session, &mut sink, &mut events, PACKETS);
    let stats = sink.stats();
    let outcome = finish_peer(&mut session);
    require_success(&outcome);

    assert_eq!(outcome.text("configured"), Some("true"));
    assert_source_media::<B>(&outcome);
    assert_eq!(stats.malformed, 0, "sink rejected malformed media");
    assert_eq!(stats.lost, 0, "sink reported lost media: {stats:?}");
    assert!(
        stats.received >= PACKETS - 10,
        "sink received only {} packets: {stats:?}",
        stats.received
    );
    assert!(non_silent > 0, "the sink decoded only silence: {stats:?}");
    assert!(
        events
            .iter()
            .any(|event| matches!(event, A2dpEvent::Streaming { .. })),
        "sink saw no Streaming event: {events:?}"
    );
    if B::EVENTS.configure {
        let peer_events = outcome.text("events").unwrap_or_default();
        assert!(
            event_count(peer_events, "configure") >= 1,
            "{} did not configure a stream: `{peer_events}`",
            B::NAME
        );
        assert!(
            event_count(peer_events, "start") >= 1,
            "{} did not start the stream: `{peer_events}`",
            B::NAME
        );
    }
    if B::REPORTS.delay_received {
        assert!(
            delay_sent || !delay_available,
            "our sink did not send a delay report"
        );
        if delay_sent {
            assert_delay_received::<B>(&outcome);
        }
    }
}

/// A peer source drives suspend, resume, and close against our sink.
pub fn source_drives_sink_lifecycle<B: Backend>() {
    let session =
        B::start(SessionOptions::new(PeerRole::Source, PeerScenario::SourceLifecycle).incoming())
            .expect("start peer");
    let (mut session, mut sink, mut events) =
        listen_sink::<B>(session, B::sink_config()).expect("sink should listen");

    let (non_silent, delay_sent, delay_available) =
        run_sink::<B>(&mut session, &mut sink, &mut events, PACKETS);
    let stats = sink.stats();
    let outcome = finish_peer(&mut session);
    require_success(&outcome);

    assert_eq!(outcome.text("configured"), Some("true"));
    let peer_events = outcome.text("events").unwrap_or_default();
    assert!(
        event_count(peer_events, "start") >= 2,
        "{} saw {} Start transitions, expected two: `{peer_events}`",
        B::NAME,
        event_count(peer_events, "start")
    );
    assert!(
        event_count(peer_events, "suspend") >= 1,
        "{} saw no Suspend transition: `{peer_events}`",
        B::NAME
    );
    assert!(
        event_count(peer_events, "close") >= 1,
        "{} saw no Close transition: `{peer_events}`",
        B::NAME
    );

    let streaming = events
        .iter()
        .filter(|event| matches!(event, A2dpEvent::Streaming { .. }))
        .count();
    assert!(
        streaming >= 2,
        "sink saw {streaming} Streaming events, expected two: {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|event| matches!(event, A2dpEvent::Suspended { .. })),
        "sink saw no Suspended event: {events:?}"
    );
    if B::REPORTS.delay_received {
        assert!(
            delay_sent || !delay_available,
            "our sink sent no delay report"
        );
    }
    assert!(
        stats.received >= PACKETS - 10,
        "sink received only {} packets: {stats:?}",
        stats.received
    );
    assert!(non_silent > 0, "the sink decoded only silence: {stats:?}");
    assert_eq!(
        sink.state(),
        SinkState::Listening,
        "the sink should return to Listening after the peer disconnects"
    );
}

/// A peer source suspends, reconfigures, resumes, and closes against our sink.
pub fn source_reconfigures_sink<B: Backend>() {
    let session =
        B::start(SessionOptions::new(PeerRole::Source, PeerScenario::SourceReconfigure).incoming())
            .expect("start peer");
    let (mut session, mut sink, mut events) =
        listen_sink::<B>(session, B::reconfigure_sink_config()).expect("sink should listen");
    assert_eq!(
        sink.codec().expect("negotiated codec").sbc.frequency,
        SamplingFrequency::Hz44100,
        "the initial configuration should use 44.1 kHz"
    );

    let mut pcm = [0i16; 2048];
    let mut non_silent = 0u64;
    let mut saw_48k = false;
    let deadline = StdInstant::now() + STREAM_TIMEOUT;
    while StdInstant::now() < deadline {
        let now = session.clock.now();
        pump_sink_recording(&mut session.link, &mut sink, now, &mut events).expect("pump sink");
        for event in &events {
            if let A2dpEvent::Configured { codec, .. } = event {
                if codec.sbc.frequency == SamplingFrequency::Hz48000 {
                    saw_48k = true;
                }
            }
        }
        let read = sink.read_pcm(&mut pcm);
        non_silent += pcm[..read].iter().filter(|sample| **sample != 0).count() as u64;
        if session.link.is_closed() {
            break;
        }
    }

    let stats = sink.stats();
    let outcome = finish_peer(&mut session);
    require_success(&outcome);

    if B::REPORTS.reconfigure {
        assert!(
            outcome.bool("reconfigured").expect("reconfigured field"),
            "{} did not complete Reconfigure: {:?}",
            B::NAME,
            outcome.text("error")
        );
        assert_eq!(
            outcome
                .u32("reconfigure_sampling_frequency")
                .expect("reconfigure_sampling_frequency field"),
            48_000
        );
    }
    let peer_events = outcome.text("events").unwrap_or_default();
    assert!(
        event_count(peer_events, "start") >= 2,
        "{} saw {} Start transitions: `{peer_events}`",
        B::NAME,
        event_count(peer_events, "start")
    );
    assert!(
        event_count(peer_events, "suspend") >= 1,
        "{} saw no Suspend transition: `{peer_events}`",
        B::NAME
    );
    assert!(
        event_count(peer_events, "reconfigure") >= 1,
        "{} saw no Reconfigure transition: `{peer_events}`",
        B::NAME
    );

    assert!(
        events
            .iter()
            .filter(|event| matches!(event, A2dpEvent::Streaming { .. }))
            .count()
            >= 2,
        "sink saw fewer than two Streaming events: {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|event| matches!(event, A2dpEvent::Suspended { .. })),
        "sink saw no Suspended event: {events:?}"
    );
    assert!(
        saw_48k,
        "sink did not adopt the reconfigured 48 kHz codec: {events:?}"
    );
    assert_eq!(
        stats.malformed, 0,
        "sink rejected media after Reconfigure: {stats:?}"
    );
    assert_eq!(
        stats.lost, 0,
        "sink reported loss after Reconfigure: {stats:?}"
    );
    assert!(
        stats.received >= PACKETS - 10,
        "sink received only {} packets: {stats:?}",
        stats.received
    );
    assert!(non_silent > 0, "the sink decoded only silence: {stats:?}");
    assert_eq!(sink.state(), SinkState::Listening);
}

/// A peer source aborts the stream against our sink.
pub fn source_aborts_sink<B: Backend>() {
    let session =
        B::start(SessionOptions::new(PeerRole::Source, PeerScenario::SourceAbort).incoming())
            .expect("start peer");
    let (mut session, mut sink, mut events) =
        listen_sink::<B>(session, B::sink_config()).expect("sink should listen");

    let (non_silent, _, _) = run_sink::<B>(&mut session, &mut sink, &mut events, PACKETS);
    let stats = sink.stats();
    let outcome = finish_peer(&mut session);
    require_success(&outcome);

    assert_eq!(outcome.text("configured"), Some("true"));
    let peer_events = outcome.text("events").unwrap_or_default();
    if B::EVENTS.abort {
        assert!(
            event_count(peer_events, "abort") >= 1,
            "{} did not send Abort: `{peer_events}`",
            B::NAME
        );
    }
    let stopped = event_count(peer_events, "close") >= 1
        || (B::EVENTS.stream_stopped && event_count(peer_events, "stream-stopped") >= 1);
    assert!(
        stopped,
        "{} did not observe the stream stopping: `{peer_events}`",
        B::NAME
    );
    assert!(
        stats.received > 0,
        "sink received no media before Abort: {stats:?}"
    );
    assert!(
        stats.received < PACKETS,
        "the source sent the full stream instead of aborting: {stats:?}"
    );
    assert!(non_silent > 0, "the sink decoded only silence: {stats:?}");
    assert_eq!(
        sink.state(),
        SinkState::Listening,
        "the sink should return to Listening after Abort"
    );
}

/// Our sink connects to a peer source over an encrypted link.
pub fn sink_connects_to_encrypted_source<B: Backend>() {
    let session =
        B::start(SessionOptions::new(PeerRole::Source, PeerScenario::Acceptor).encrypted())
            .expect("start peer");
    let (mut session, mut sink, mut events, handle) =
        start_sink::<B>(session, B::sink_config(), false, true).expect("sink should start");
    let handle = handle.expect("the link should be secured");

    let (non_silent, _, _) = run_sink::<B>(&mut session, &mut sink, &mut events, PACKETS);
    assert!(
        session
            .link
            .stack
            .security(handle)
            .is_some_and(|state| state.encrypted),
        "the link stopped being encrypted while streaming"
    );

    let stats = sink.stats();
    let outcome = finish_peer(&mut session);
    require_success(&outcome);

    assert_encrypted_outcome::<B>(&outcome);
    assert_eq!(
        outcome.text("configured"),
        Some("true"),
        "{} did not accept our SetConfiguration: {:?}",
        B::NAME,
        outcome.text("error")
    );
    assert_source_media::<B>(&outcome);
    assert_eq!(stats.malformed, 0, "sink rejected malformed media");
    assert_eq!(stats.lost, 0, "sink reported lost media: {stats:?}");
    assert!(
        stats.received >= PACKETS - 10,
        "sink received only {} packets: {stats:?}",
        stats.received
    );
    assert!(non_silent > 0, "the sink decoded only silence: {stats:?}");
    assert!(
        events
            .iter()
            .any(|event| matches!(event, A2dpEvent::Streaming { .. })),
        "sink saw no Streaming event: {events:?}"
    );
}

/// Our sink skips SDP and connects directly to a peer source.
pub fn sink_connects_directly_to_source<B: Backend>() {
    let session =
        B::start(SessionOptions::new(PeerRole::Source, PeerScenario::Acceptor).packets(8))
            .expect("start peer");
    let (mut session, mut sink, mut events, _) =
        start_sink::<B>(session, B::sink_config(), true, false).expect("sink should start");

    // Do not drain past the last packet: the BTstack peer schedules its own
    // finish shortly after sending the target, and it must still be alive to
    // observe the signaling channel closing.
    let mut pcm = [0i16; 2048];
    let mut non_silent = 0u64;
    let deadline = StdInstant::now() + STREAM_TIMEOUT;
    while StdInstant::now() < deadline {
        let now = session.clock.now();
        pump_sink_recording(&mut session.link, &mut sink, now, &mut events).expect("pump sink");
        let read = sink.read_pcm(&mut pcm);
        non_silent += pcm[..read].iter().filter(|sample| **sample != 0).count() as u64;
        if sink.stats().received >= 8 || session.link.is_closed() {
            break;
        }
    }

    let stats = sink.stats();
    sink.disconnect(session.clock.now())
        .expect("disconnect sink");
    assert_eq!(sink.state(), SinkState::Idle);

    let close_window = StdInstant::now() + StdDuration::from_secs(2);
    while StdInstant::now() < close_window && !session.link.is_closed() {
        let now = session.clock.now();
        pump_sink_recording(&mut session.link, &mut sink, now, &mut events)
            .expect("pump disconnect");
    }

    let outcome = finish_peer(&mut session);
    require_success(&outcome);

    assert_eq!(outcome.text("configured"), Some("true"));
    assert_configured_codec::<B>(&outcome, "sbc");
    let peer_events = outcome.text("events").unwrap_or_default();
    assert!(
        event_count(peer_events, "start") >= 1,
        "{} did not start the stream: `{peer_events}`",
        B::NAME
    );
    assert!(
        stats.received >= 6,
        "sink received only {} packets: {stats:?}",
        stats.received
    );
    assert!(non_silent > 0, "the sink decoded only silence");
    if B::EVENTS.signaling_close {
        assert!(
            event_count(peer_events, "signaling-close") >= 1,
            "{} did not observe the AVDTP signaling channel closing: `{peer_events}`",
            B::NAME
        );
    }
}

/// Our sink skips an incompatible endpoint on the peer source.
pub fn sink_skips_incompatible_endpoint<B: Backend>() {
    let session = B::start(
        SessionOptions::new(PeerRole::Source, PeerScenario::MultiEndpoint)
            .packets(20)
            .duration(StdDuration::from_secs(20)),
    )
    .expect("start peer");
    // The peer exposes an AAC source endpoint before its SBC endpoint. Our sink
    // must skip the AAC endpoint and configure the SBC one.
    let (mut session, mut sink, mut events, _) =
        start_sink::<B>(session, B::sink_config(), false, false).expect("sink should start");

    let (non_silent, _, _) = run_sink::<B>(&mut session, &mut sink, &mut events, 20);
    let stats = sink.stats();
    let outcome = finish_peer(&mut session);
    require_success(&outcome);

    assert_eq!(outcome.text("configured"), Some("true"));
    let sent = outcome.u32("packets_sent").expect("packets_sent field");
    assert!(sent >= 15, "{} sent only {sent} packets", B::NAME);
    assert_eq!(
        stats.malformed, 0,
        "sink rejected malformed media: {stats:?}"
    );
    assert_eq!(stats.lost, 0, "sink reported lost media: {stats:?}");
    assert!(
        stats.received >= 15,
        "sink received only {} packets: {stats:?}",
        stats.received
    );
    assert!(non_silent > 0, "the sink decoded only silence: {stats:?}");
}

// ---------------------------------------------------------------------------
// Injected media
// ---------------------------------------------------------------------------

/// Connects our sink to the peer `inject` source and returns the running state.
fn start_inject_sink<B: Backend>(jitter_target: u32) -> (InteropSession, A2dpSink, Vec<A2dpEvent>) {
    let session = B::start(
        SessionOptions::new(PeerRole::Source, PeerScenario::Inject)
            .packets(60)
            .duration(StdDuration::from_secs(40)),
    )
    .expect("start peer");
    let (session, sink, events, _) =
        start_sink::<B>(session, B::inject_sink_config(jitter_target), false, false)
            .expect("sink should start");
    (session, sink, events)
}

/// Our sink handles reordering, loss, and malformed media from a peer source.
pub fn sink_handles_reordering_loss_and_malformed_media<B: Backend>() {
    let (mut session, mut sink, mut events) = start_inject_sink::<B>(1024);

    let mut pcm = [0i16; 4096];
    let mut non_silent = 0u64;
    let deadline = StdInstant::now() + STREAM_TIMEOUT;
    while StdInstant::now() < deadline {
        let now = session.clock.now();
        pump_sink_recording(&mut session.link, &mut sink, now, &mut events).expect("pump sink");
        let read = sink.read_pcm(&mut pcm);
        non_silent += pcm[..read].iter().filter(|sample| **sample != 0).count() as u64;
        if sink.stats().received >= 50 || session.link.is_closed() {
            break;
        }
    }

    let stats = sink.stats();
    let outcome = finish_peer(&mut session);
    require_success(&outcome);
    assert_eq!(outcome.text("configured"), Some("true"));
    assert_eq!(outcome.text("streaming"), Some("true"));
    assert_eq!(outcome.u32("packets_sent").expect("packets_sent field"), 60);

    // Packets 4..=7, 12, 13, and 14 are malformed: bad RTP version, wrong
    // payload type, truncated header, bad SBC sync word, a fragmented SBC
    // payload, a zero frame count, and reserved payload-header bits.
    assert!(
        stats.malformed >= 7,
        "sink accepted malformed RTP/SBC packets: {stats:?}"
    );
    assert!(
        stats.reordered >= 2,
        "sink did not accept reordered packets inside the jitter window: {stats:?}"
    );
    assert_eq!(
        stats.late, 0,
        "sink dropped packets inside the jitter window: {stats:?}"
    );
    assert!(
        stats.lost >= 5,
        "sink did not report the sequence and timestamp gaps: {stats:?}"
    );
    assert!(
        events
            .iter()
            .any(|event| matches!(event, A2dpEvent::RtpLoss { .. })),
        "sink never emitted RtpLoss: {events:?}"
    );
    assert!(non_silent > 0, "the sink decoded only silence");
}

/// Our sink drops late media outside a small jitter target.
pub fn sink_drops_late_media_outside_a_small_jitter_target<B: Backend>() {
    let (mut session, mut sink, mut events) = start_inject_sink::<B>(0);

    let mut pcm = [0i16; 4096];
    let deadline = StdInstant::now() + STREAM_TIMEOUT;
    while StdInstant::now() < deadline {
        let now = session.clock.now();
        pump_sink_recording(&mut session.link, &mut sink, now, &mut events).expect("pump sink");
        let _ = sink.read_pcm(&mut pcm);
        if sink.stats().received >= 50 || session.link.is_closed() {
            break;
        }
    }

    let stats = sink.stats();
    let outcome = finish_peer(&mut session);
    require_success(&outcome);

    assert!(
        stats.late >= 1,
        "sink accepted a packet outside the jitter window: {stats:?}"
    );
    assert_eq!(
        stats.reordered, 0,
        "sink accepted a reordered packet with a zero jitter target: {stats:?}"
    );
}

/// Our sink reports PCM overrun and underrun against a peer source.
pub fn sink_reports_pcm_overrun_and_underrun<B: Backend>() {
    let (mut session, mut sink, mut events) = start_inject_sink::<B>(1024);

    // Do not read PCM until the receive ring has overflowed.
    let deadline = StdInstant::now() + STREAM_TIMEOUT;
    while StdInstant::now() < deadline {
        let now = session.clock.now();
        pump_sink_recording(&mut session.link, &mut sink, now, &mut events).expect("pump sink");
        if sink.stats().overruns > 0 || sink.stats().received >= 50 || session.link.is_closed() {
            break;
        }
    }

    let stats = sink.stats();
    assert!(
        stats.overruns > 0,
        "the sink never overflowed its PCM ring: {stats:?}"
    );
    assert!(
        events
            .iter()
            .any(|event| matches!(event, A2dpEvent::PcmOverrun { .. })),
        "sink never emitted PcmOverrun: {events:?}"
    );

    // Draining more than one ring worth while streaming is a short read, so the
    // sink must report an underrun too.
    let mut pcm = [0i16; 16384];
    let read = sink.read_pcm(&mut pcm);
    assert!(read > 0, "the PCM ring was empty after an overrun");
    while let Some(event) = sink.poll_event() {
        events.push(event);
    }
    assert!(
        events
            .iter()
            .any(|event| matches!(event, A2dpEvent::PcmUnderrun { .. })),
        "sink never emitted PcmUnderrun: {events:?}"
    );

    let deadline = StdInstant::now() + STREAM_TIMEOUT;
    while StdInstant::now() < deadline && !session.link.is_closed() && sink.stats().received < 50 {
        let now = session.clock.now();
        pump_sink_recording(&mut session.link, &mut sink, now, &mut events).expect("drain sink");
        let _ = sink.read_pcm(&mut pcm);
    }

    let outcome = finish_peer(&mut session);
    require_success(&outcome);
}

// ---------------------------------------------------------------------------
// Raw AVDTP transactions
// ---------------------------------------------------------------------------

/// Our raw AVDTP session drives GetConfiguration, Reconfigure, and Abort.
pub fn session_exercises_get_configuration_reconfigure_and_abort<B: Backend>() {
    let mut interop = B::start(
        SessionOptions::new(PeerRole::Sink, PeerScenario::Signaling)
            .packets(1)
            .duration(StdDuration::from_secs(20)),
    )
    .expect("start peer");
    let handle = page_for_session::<B>(&mut interop).expect("the ACL link should come up");

    let local_capabilities = mandatory_capabilities();
    let mut session = Session::new(SessionConfig::default()).expect("create AVDTP session");
    let local_seid = session
        .add_audio_sep(SepType::Source, &local_capabilities)
        .expect("add source endpoint");

    session
        .connect_signaling(interop.clock.now(), handle)
        .expect("open AVDTP signaling");
    wait_avdtp_event(
        &mut interop.link,
        &mut session,
        &interop.clock,
        CONNECT_TIMEOUT,
        |event| matches!(event, avdtp::Event::SignalingConnected { .. }),
    )
    .expect("signaling should connect");

    let signaling_cid = session.signaling_cid();

    session
        .discover(interop.clock.now())
        .expect("discover endpoints");
    wait_avdtp_event(
        &mut interop.link,
        &mut session,
        &interop.clock,
        CONNECT_TIMEOUT,
        |event| matches!(event, avdtp::Event::DiscoveryComplete { .. }),
    )
    .expect("discovery should complete");

    let seid = session
        .remote_seps()
        .iter()
        .find(|sep| sep.tsep == SepType::Sink && sep.media_type == MediaType::Audio)
        .map(|sep| sep.seid)
        .expect("the peer should expose an audio sink endpoint");

    // GetAllCapabilities is the only way to see Delay Reporting, which
    // GetCapabilities omits.
    session
        .get_all_capabilities(interop.clock.now(), seid)
        .expect("request all capabilities");
    wait_avdtp_event(
        &mut interop.link,
        &mut session,
        &interop.clock,
        CONNECT_TIMEOUT,
        |event| matches!(event, avdtp::Event::CapabilitiesReceived { seid: received } if *received == seid),
    )
    .expect("all capabilities should arrive");
    let remote = session.remote_sep(seid).expect("cached endpoint");
    assert!(remote.contains_category(0x01), "Media Transport missing");
    assert!(remote.contains_category(0x07), "Media Codec missing");
    assert!(
        remote.contains_category(0x08),
        "GetAllCapabilities did not return Delay Reporting"
    );

    let configuration = configuration_capabilities(
        sbc_config(
            SamplingFrequency::Hz44100,
            ChannelMode::JointStereo,
            Blocks::Sixteen,
            Subbands::Eight,
            AllocationMethod::Loudness,
        ),
        true,
    );
    session
        .set_configuration(interop.clock.now(), seid, local_seid, &configuration)
        .expect("configure the stream");
    wait_avdtp_event(
        &mut interop.link,
        &mut session,
        &interop.clock,
        CONNECT_TIMEOUT,
        |event| matches!(event, avdtp::Event::Configured { .. }),
    )
    .expect("SetConfiguration should be accepted");

    session
        .open(interop.clock.now(), seid)
        .expect("open the stream");
    wait_avdtp_event(
        &mut interop.link,
        &mut session,
        &interop.clock,
        CONNECT_TIMEOUT,
        |event| matches!(event, avdtp::Event::Opened { .. }),
    )
    .expect("Open should be accepted");

    let media_cid = match wait_avdtp_event(
        &mut interop.link,
        &mut session,
        &interop.clock,
        CONNECT_TIMEOUT,
        |event| matches!(event, avdtp::Event::MediaConnected { .. }),
    )
    .expect("the media channel should connect")
    {
        avdtp::Event::MediaConnected { cid } => cid,
        other => panic!("unexpected AVDTP event: {other:?}"),
    };

    session
        .get_configuration(interop.clock.now(), seid)
        .expect("request the configuration");
    wait_avdtp_event(
        &mut interop.link,
        &mut session,
        &interop.clock,
        CONNECT_TIMEOUT,
        |event| matches!(event, avdtp::Event::CapabilitiesReceived { seid: received } if *received == seid),
    )
    .expect("GetConfiguration should return a configuration");
    assert!(
        session
            .remote_sep(seid)
            .expect("cached endpoint")
            .contains_category(0x07),
        "GetConfiguration response has no Media Codec"
    );

    let reconfigured = codec_capabilities(B::reconfigure_config());
    session
        .reconfigure(interop.clock.now(), seid, &reconfigured)
        .expect("reconfigure the stream");
    wait_avdtp_event(
        &mut interop.link,
        &mut session,
        &interop.clock,
        CONNECT_TIMEOUT,
        |event| matches!(event, avdtp::Event::Configured { .. }),
    )
    .expect("Reconfigure should be accepted");
    assert_eq!(
        session.stream().expect("active stream").capabilities,
        reconfigured.as_slice()
    );

    session
        .start(interop.clock.now(), seid)
        .expect("start the stream");
    wait_avdtp_event(
        &mut interop.link,
        &mut session,
        &interop.clock,
        CONNECT_TIMEOUT,
        |event| matches!(event, avdtp::Event::Started { .. }),
    )
    .expect("Start should be accepted");

    session
        .abort(interop.clock.now(), seid)
        .expect("abort the stream");
    assert!(session.stream().is_none(), "Abort kept a stream");
    assert!(
        session.media_cid().is_none(),
        "Abort kept the media channel"
    );

    // Let Abort complete on both sides before closing the signaling channel.
    // The peer acknowledges Abort and tears down its media channel, and the
    // single outstanding L2CAP signaling transaction must finish first.
    let settle = StdInstant::now() + StdDuration::from_secs(1);
    while StdInstant::now() < settle && interop.link.stack.l2cap_channel(media_cid).is_some() {
        pump_avdtp(&mut interop.link, &mut session, &interop.clock).expect("pump abort");
    }
    assert!(
        interop.link.stack.l2cap_channel(media_cid).is_none(),
        "the media channel did not close after Abort"
    );

    session.disconnect().expect("disconnect signaling");

    // A local `Session::disconnect` tears the session down immediately, so it
    // does not emit `SignalingClosed`; wait for the L2CAP channel itself.
    let signaling_cid = signaling_cid.expect("signaling channel");
    let settle = StdInstant::now() + StdDuration::from_secs(2);
    while StdInstant::now() < settle
        && !interop.link.is_closed()
        && interop.link.stack.l2cap_channel(signaling_cid).is_some()
    {
        pump_avdtp(&mut interop.link, &mut session, &interop.clock).expect("pump disconnect");
    }
    assert!(
        interop.link.stack.l2cap_channel(signaling_cid).is_none() || interop.link.is_closed(),
        "the signaling channel did not close"
    );

    let finish_window = StdInstant::now() + StdDuration::from_secs(2);
    while StdInstant::now() < finish_window && !interop.link.is_closed() {
        pump_avdtp(&mut interop.link, &mut session, &interop.clock).expect("pump signaling");
    }

    let outcome = finish_peer(&mut interop);
    require_success(&outcome);
    let peer_events = outcome.text("events").unwrap_or_default();
    // Peers differ in whether they report the SetConfiguration and the
    // Reconfigure as two `configure` events or as `configure` + `reconfigure`.
    let configuration_events =
        event_count(peer_events, "configure") + event_count(peer_events, "reconfigure");
    assert!(
        configuration_events >= 2,
        "{} did not report the SetConfiguration and Reconfigure: `{peer_events}`",
        B::NAME
    );
    assert!(
        event_count(peer_events, "close") >= 1,
        "{} did not release the stream on Abort: `{peer_events}`",
        B::NAME
    );
    if B::EVENTS.signaling_close {
        assert!(
            event_count(peer_events, "signaling-close") >= 1,
            "{} did not observe the signaling channel closing: `{peer_events}`",
            B::NAME
        );
    }
}

/// Our raw AVDTP session observes the peer rejecting an invalid SetConfiguration.
pub fn session_observes_set_configuration_rejection<B: Backend>() {
    let mut interop = B::start(
        SessionOptions::new(PeerRole::Sink, PeerScenario::Signaling)
            .packets(1)
            .duration(StdDuration::from_secs(20)),
    )
    .expect("start peer");
    let handle = page_for_session::<B>(&mut interop).expect("the ACL link should come up");

    let local_capabilities = mandatory_capabilities();
    let mut session = Session::new(SessionConfig::default()).expect("create AVDTP session");
    let local_seid = session
        .add_audio_sep(SepType::Source, &local_capabilities)
        .expect("add source endpoint");
    session
        .connect_signaling(interop.clock.now(), handle)
        .expect("open AVDTP signaling");
    wait_avdtp_event(
        &mut interop.link,
        &mut session,
        &interop.clock,
        CONNECT_TIMEOUT,
        |event| matches!(event, avdtp::Event::SignalingConnected { .. }),
    )
    .expect("signaling should connect");

    session
        .discover(interop.clock.now())
        .expect("discover endpoints");
    wait_avdtp_event(
        &mut interop.link,
        &mut session,
        &interop.clock,
        CONNECT_TIMEOUT,
        |event| matches!(event, avdtp::Event::DiscoveryComplete { .. }),
    )
    .expect("discovery should complete");
    let seid = session
        .remote_seps()
        .iter()
        .find(|sep| sep.tsep == SepType::Sink && sep.media_type == MediaType::Audio)
        .map(|sep| sep.seid)
        .expect("the peer should expose an audio sink endpoint");

    // Two sampling-frequency bits set: the peer reports a codec-specific error.
    let invalid_configuration = [0x01, 0x00, 0x07, 0x06, 0x00, 0x00, 0x31, 0x15, 0x20, 0x20];
    session
        .set_configuration(
            interop.clock.now(),
            seid,
            local_seid,
            &invalid_configuration,
        )
        .expect("send an invalid configuration");
    let rejected = wait_avdtp_event(
        &mut interop.link,
        &mut session,
        &interop.clock,
        CONNECT_TIMEOUT,
        |event| matches!(event, avdtp::Event::Rejected { .. }),
    )
    .expect("the peer should reject the invalid SBC configuration");
    let expected = B::set_configuration_rejection()
        .expect("this backend must validate codec parameters to run this test");
    assert_eq!(
        rejected,
        avdtp::Event::Rejected {
            signal: avdtp::SignalId::SetConfiguration,
            error: expected,
        }
    );
    assert!(
        session.stream().is_none(),
        "a rejected configuration kept a stream"
    );
    assert_eq!(
        session.local_seps()[0].state,
        StreamState::Idle,
        "a rejected configuration changed the local endpoint state"
    );

    let signaling_cid = session.signaling_cid().expect("signaling channel");
    session.disconnect().expect("disconnect signaling");
    let settle = StdInstant::now() + StdDuration::from_secs(2);
    while StdInstant::now() < settle
        && !interop.link.is_closed()
        && interop.link.stack.l2cap_channel(signaling_cid).is_some()
    {
        pump_avdtp(&mut interop.link, &mut session, &interop.clock).expect("pump disconnect");
    }

    let outcome = finish_peer(&mut interop);
    require_success(&outcome);
}

/// Our raw AVDTP session observes the peer rejecting an invalid Reconfigure.
pub fn session_observes_reconfigure_rejection<B: Backend>() {
    let mut interop = B::start(
        SessionOptions::new(PeerRole::Sink, PeerScenario::Signaling)
            .packets(1)
            .duration(StdDuration::from_secs(20)),
    )
    .expect("start peer");
    let handle = page_for_session::<B>(&mut interop).expect("the ACL link should come up");

    let local_capabilities = mandatory_capabilities();
    let mut session = Session::new(SessionConfig::default()).expect("create AVDTP session");
    let local_seid = session
        .add_audio_sep(SepType::Source, &local_capabilities)
        .expect("add source endpoint");
    session
        .connect_signaling(interop.clock.now(), handle)
        .expect("open AVDTP signaling");
    wait_avdtp_event(
        &mut interop.link,
        &mut session,
        &interop.clock,
        CONNECT_TIMEOUT,
        |event| matches!(event, avdtp::Event::SignalingConnected { .. }),
    )
    .expect("signaling should connect");

    session
        .discover(interop.clock.now())
        .expect("discover endpoints");
    wait_avdtp_event(
        &mut interop.link,
        &mut session,
        &interop.clock,
        CONNECT_TIMEOUT,
        |event| matches!(event, avdtp::Event::DiscoveryComplete { .. }),
    )
    .expect("discovery should complete");
    let seid = session
        .remote_seps()
        .iter()
        .find(|sep| sep.tsep == SepType::Sink && sep.media_type == MediaType::Audio)
        .map(|sep| sep.seid)
        .expect("the peer should expose an audio sink endpoint");

    let configuration = configuration_capabilities(
        sbc_config(
            SamplingFrequency::Hz44100,
            ChannelMode::JointStereo,
            Blocks::Sixteen,
            Subbands::Eight,
            AllocationMethod::Loudness,
        ),
        true,
    );
    session
        .set_configuration(interop.clock.now(), seid, local_seid, &configuration)
        .expect("configure the stream");
    wait_avdtp_event(
        &mut interop.link,
        &mut session,
        &interop.clock,
        CONNECT_TIMEOUT,
        |event| matches!(event, avdtp::Event::Configured { .. }),
    )
    .expect("SetConfiguration should be accepted");
    session
        .open(interop.clock.now(), seid)
        .expect("open the stream");
    wait_avdtp_event(
        &mut interop.link,
        &mut session,
        &interop.clock,
        CONNECT_TIMEOUT,
        |event| matches!(event, avdtp::Event::Opened { .. }),
    )
    .expect("Open should be accepted");

    // Reconfigure may only carry Media Codec or Content Protection.
    session
        .reconfigure(interop.clock.now(), seid, &[0x01, 0x00])
        .expect("send an invalid reconfigure");
    let rejected = wait_avdtp_event(
        &mut interop.link,
        &mut session,
        &interop.clock,
        CONNECT_TIMEOUT,
        |event| matches!(event, avdtp::Event::Rejected { .. }),
    )
    .expect("the peer should reject a Reconfigure with Media Transport");
    let expected = B::reconfigure_rejection()
        .expect("this backend must validate capability categories to run this test");
    assert_eq!(
        rejected,
        avdtp::Event::Rejected {
            signal: avdtp::SignalId::Reconfigure,
            error: expected,
        }
    );
    assert_eq!(
        session.stream().expect("active stream").state,
        StreamState::Open,
        "a rejected Reconfigure changed the stream state"
    );
    assert_eq!(
        session.stream().expect("active stream").capabilities,
        configuration.as_slice(),
        "a rejected Reconfigure changed the stream capabilities"
    );

    let signaling_cid = session.signaling_cid().expect("signaling channel");
    session.disconnect().expect("disconnect signaling");
    let settle = StdInstant::now() + StdDuration::from_secs(2);
    while StdInstant::now() < settle
        && !interop.link.is_closed()
        && interop.link.stack.l2cap_channel(signaling_cid).is_some()
    {
        pump_avdtp(&mut interop.link, &mut session, &interop.clock).expect("pump disconnect");
    }

    let outcome = finish_peer(&mut interop);
    require_success(&outcome);
}

// ---------------------------------------------------------------------------
// Configuration helpers
// ---------------------------------------------------------------------------

/// Builds an AVDTP capability list for one SBC configuration.
fn configuration_capabilities(config: SbcConfig, delay_reporting: bool) -> Vec<u8> {
    let mut sbc = [0u8; 6];
    let len = Capabilities::from_config(config)
        .encode(&mut sbc)
        .expect("encode SBC capabilities");
    let mut capabilities = vec![
        0x01,
        0x00,
        0x07,
        u8::try_from(len).expect("capability length"),
    ];
    capabilities.extend_from_slice(&sbc[..len]);
    if delay_reporting {
        capabilities.extend_from_slice(&[0x08, 0x00]);
    }
    capabilities
}

/// Builds the Media Codec capability that Reconfigure allows.
fn codec_capabilities(config: SbcConfig) -> Vec<u8> {
    let mut sbc = [0u8; 6];
    let len = Capabilities::from_config(config)
        .encode(&mut sbc)
        .expect("encode SBC capabilities");
    let mut capabilities = vec![0x07, u8::try_from(len).expect("capability length")];
    capabilities.extend_from_slice(&sbc[..len]);
    capabilities
}

/// Builds the full mandatory SBC capability list plus Delay Reporting.
fn mandatory_capabilities() -> Vec<u8> {
    let mut sbc = [0u8; 6];
    let len = Capabilities::a2dp_mandatory()
        .encode(&mut sbc)
        .expect("encode SBC capabilities");
    let mut capabilities = vec![
        0x01,
        0x00,
        0x07,
        u8::try_from(len).expect("capability length"),
    ];
    capabilities.extend_from_slice(&sbc[..len]);
    capabilities.extend_from_slice(&[0x08, 0x00]);
    capabilities
}

fn sbc_config(
    frequency: SamplingFrequency,
    channel_mode: ChannelMode,
    blocks: Blocks,
    subbands: Subbands,
    allocation: AllocationMethod,
) -> SbcConfig {
    SbcConfig {
        frequency,
        channel_mode,
        blocks,
        subbands,
        allocation,
        bitpool: 32,
    }
}

/// Builds a source that advertises exactly `config` and selects it.
fn source_config_for(config: SbcConfig) -> SourceConfig {
    SourceConfig {
        local_capabilities: Capabilities::from_config(config),
        preferences: Preferences {
            frequency: config.frequency,
            channel_mode: config.channel_mode,
            blocks: config.blocks,
            subbands: config.subbands,
            allocation: config.allocation,
            bitpool: BitpoolPolicy::Fixed(config.bitpool),
        },
        ..SourceConfig::default()
    }
}

/// The narrow 16-block/4-subband sink configuration used by media tests.
fn default_inject_sink_config(jitter_target: u32) -> SinkConfig {
    SinkConfig {
        jitter_target,
        ..narrow_sink_config()
    }
}

/// A sink that accepts both 44.1 and 48 kHz so a peer can reconfigure it.
fn default_reconfigure_sink_config() -> SinkConfig {
    let base = SbcConfig {
        frequency: SamplingFrequency::Hz44100,
        channel_mode: ChannelMode::JointStereo,
        blocks: Blocks::Sixteen,
        subbands: Subbands::Eight,
        allocation: AllocationMethod::Loudness,
        bitpool: 41,
    };
    let mut local_capabilities = Capabilities::from_config(base);
    local_capabilities.sampling_frequencies |= SamplingFrequency::Hz48000.mask();
    SinkConfig {
        local_capabilities,
        preferences: Preferences {
            frequency: SamplingFrequency::Hz44100,
            channel_mode: base.channel_mode,
            blocks: base.blocks,
            subbands: base.subbands,
            allocation: base.allocation,
            bitpool: BitpoolPolicy::Fixed(base.bitpool),
        },
        ..SinkConfig::default()
    }
}

// ---------------------------------------------------------------------------
// Raw AVDTP plumbing
// ---------------------------------------------------------------------------

/// Forwards one core event to an AVDTP session.
fn forward_avdtp(session: &mut Session, now: Instant, event: CoreEvent<'_>) -> Result<(), String> {
    if let Some(record) = CoreRecord::from_core(event) {
        if let Some(input) = shared_avdtp::input(&record) {
            session
                .handle_core_event(now, input)
                .map_err(|error| format!("AVDTP session rejected a core event: {error:?}"))?;
        }
    }
    Ok(())
}

/// Applies one AVDTP action to the core stack.
fn apply_avdtp(link: &mut HciLink, now: Instant, action: AvdtpAction<'_>) -> Result<(), String> {
    shared_avdtp::apply_action(&mut link.stack, now, action, &mut link.pending)
}

fn pump_avdtp(link: &mut HciLink, session: &mut Session, clock: &Clock) -> Result<(), String> {
    let now = clock.now();
    link.service(now, |now, event| forward_avdtp(session, now, event))?;
    while let Some(action) = session.poll_action() {
        apply_avdtp(link, now, action)?;
    }
    session.handle_timeout(now);
    Ok(())
}

/// Drives an AVDTP session until `matches` accepts an event.
fn wait_avdtp_event(
    link: &mut HciLink,
    session: &mut Session,
    clock: &Clock,
    timeout: StdDuration,
    mut matches: impl FnMut(&avdtp::Event) -> bool,
) -> Result<avdtp::Event, String> {
    let start = StdInstant::now();
    while start.elapsed() < timeout {
        pump_avdtp(link, session, clock)?;
        while let Some(event) = session.poll_event() {
            if matches(&event) {
                return Ok(event);
            }
        }
        if link.is_closed() {
            return Err("peer closed the transport while waiting for AVDTP".into());
        }
    }
    Err(format!(
        "AVDTP transaction did not complete; stream={:?} counters={:?}",
        session.stream().map(|stream| stream.state),
        session.counters()
    ))
}

// ---------------------------------------------------------------------------
// Raw L2CAP Enhanced Retransmission Mode
// ---------------------------------------------------------------------------

/// The private PSM the peer registers for its raw ERTM service.
const ERTM_PSM: u16 = 0x1001;
/// The MPS our side advertises, small enough that test SDUs are segmented into
/// several I-frames in both directions.
const ERTM_MPS: u16 = 128;
const ERTM_TX_WINDOW: u8 = 8;
/// The number of SDUs each direction exchanges. The peer also uses this value
/// as its receive expectation, so both sides send and expect the same count.
const ERTM_PACKETS: u32 = 24;

fn ertm_channel_params() -> L2capChannelParams {
    ertm_channel_params_with_mps(ERTM_MPS)
}

fn ertm_channel_params_with_mps(mps: u16) -> L2capChannelParams {
    L2capChannelParams::enhanced_retransmission(
        672,
        ErtmParams {
            tx_window: ERTM_TX_WINDOW,
            max_transmit: 3,
            retransmission_timeout: 200,
            monitor_timeout: 12_000,
            mps,
            fcs: true,
        },
    )
}

/// Rebuilds the SDUs the peer sends, so the test validates the peer's payloads
/// instead of merely counting them.
fn peer_sdu(index: u32) -> Vec<u8> {
    let length = 160 + usize::try_from(index % 4).expect("small index") * 80;
    (0..length)
        .map(|offset| {
            (index
                .wrapping_mul(37)
                .wrapping_add((offset as u32).wrapping_mul(11))
                .wrapping_add(5)) as u8
        })
        .collect()
}

/// Builds the SDUs the Rust side sends. The peer echoes them unchanged.
fn rust_sdu(index: u32) -> Vec<u8> {
    let length = 150 + usize::try_from(index % 4).expect("small index") * 100;
    (0..length)
        .map(|offset| {
            (index
                .wrapping_mul(53)
                .wrapping_add((offset as u32).wrapping_mul(17))
                .wrapping_add(3)) as u8
        })
        .collect()
}

fn peer_bytes() -> u32 {
    (0..ERTM_PACKETS)
        .map(|index| peer_sdu(index).len() as u32)
        .sum()
}

fn rust_bytes() -> u32 {
    (0..ERTM_PACKETS)
        .map(|index| rust_sdu(index).len() as u32)
        .sum()
}

#[derive(Debug)]
enum ErtmEvent {
    Data { cid: ChannelId, data: Vec<u8> },
    Closed { cid: ChannelId, reason: Status },
}

fn service_ertm(
    link: &mut HciLink,
    clock: &Clock,
    events: &mut Vec<ErtmEvent>,
) -> Result<(), String> {
    link.service(clock.now(), |_, event| {
        match event {
            CoreEvent::L2capData { cid, data, .. } => events.push(ErtmEvent::Data {
                cid,
                data: data.to_vec(),
            }),
            CoreEvent::L2capChannelClosed { cid, reason, .. } => {
                events.push(ErtmEvent::Closed { cid, reason });
            }
            CoreEvent::InitFailed { stage, status } => {
                return Err(format!(
                    "HCI initialization failed at {stage:?}: {status:?}"
                ));
            }
            CoreEvent::Disconnected { reason, .. } => {
                return Err(format!("the link disconnected: {reason:?}"));
            }
            _ => {}
        }
        Ok(())
    })
}

/// Pages the peer, waits for the ACL link, and opens an ERTM channel to its
/// raw L2CAP service.
fn open_ertm_channel(
    link: &mut HciLink,
    clock: &Clock,
    timeout: StdDuration,
    events: &mut Vec<ErtmEvent>,
) -> Result<(ConnHandle, ChannelId), String> {
    open_ertm_channel_with_params(link, clock, timeout, events, ertm_channel_params())
}

fn open_ertm_channel_with_params(
    link: &mut HciLink,
    clock: &Clock,
    timeout: StdDuration,
    events: &mut Vec<ErtmEvent>,
    params: L2capChannelParams,
) -> Result<(ConnHandle, ChannelId), String> {
    let start = StdInstant::now();
    link.stack
        .connect(clock.now(), PEER_ADDR)
        .map_err(|error| format!("cannot page the peer: {error:?}"))?;

    let handle = loop {
        service_ertm(link, clock, events)?;
        if let Some(connection) = link.stack.connections().next() {
            break connection.handle;
        }
        if link.is_closed() {
            return Err("peer closed the transport before the link was established".into());
        }
        if start.elapsed() >= timeout {
            return Err("the link was not established in time".into());
        }
    };

    let start = StdInstant::now();
    let cid = loop {
        match link
            .stack
            .l2cap_connect_with_params(clock.now(), handle, ERTM_PSM, params)
        {
            Ok(cid) => break cid,
            Err(Error::WouldBlock) => {
                service_ertm(link, clock, events)?;
                if start.elapsed() >= timeout {
                    return Err("L2CAP signaling stayed busy".into());
                }
            }
            Err(error) => return Err(format!("cannot open the ERTM channel: {error:?}")),
        }
    };

    let start = StdInstant::now();
    loop {
        service_ertm(link, clock, events)?;
        let closed = events.iter().find_map(|event| match event {
            ErtmEvent::Closed {
                cid: closed,
                reason,
            } if *closed == cid => Some(*reason),
            _ => None,
        });
        match link.stack.l2cap_channel(cid) {
            Some(info) if info.state == ChannelState::Open => return Ok((handle, cid)),
            None => {
                return Err(match closed {
                    Some(reason) => format!("the ERTM channel closed before opening ({reason:?})"),
                    None => "the peer rejected the ERTM channel".to_string(),
                });
            }
            Some(_) => {}
        }
        if start.elapsed() >= timeout {
            return Err("the ERTM channel did not open in time".into());
        }
    }
}

struct ErtmExchange {
    counters: ErtmCounters,
}

/// Sends one SDU at a time, waits for its echo, and records the peer's own
/// SDUs. The core retains one SDU per direction, so the next send waits until
/// the previous echo proves the SDU was acknowledged.
fn exchange_ertm(
    link: &mut HciLink,
    clock: &Clock,
    cid: ChannelId,
    timeout: StdDuration,
    events: &mut Vec<ErtmEvent>,
) -> Result<ErtmExchange, String> {
    let mut sent = 0u32;
    let mut echoes = 0u32;
    let mut peer_sdus = 0u32;
    let start = StdInstant::now();

    while echoes < ERTM_PACKETS || peer_sdus < ERTM_PACKETS {
        service_ertm(link, clock, events)?;

        for event in events.drain(..) {
            match event {
                ErtmEvent::Data {
                    cid: data_cid,
                    data,
                } if data_cid == cid => {
                    if echoes < ERTM_PACKETS && data == rust_sdu(echoes) {
                        echoes += 1;
                    } else if peer_sdus < ERTM_PACKETS && data == peer_sdu(peer_sdus) {
                        peer_sdus += 1;
                    } else {
                        return Err(format!(
                            "unexpected ERTM SDU ({} bytes) after {echoes} echoes and \
                             {peer_sdus} peer SDUs",
                            data.len()
                        ));
                    }
                }
                ErtmEvent::Closed {
                    cid: closed,
                    reason,
                } if closed == cid => {
                    return Err(format!(
                        "the ERTM channel closed ({reason:?}) after {echoes} echoes and \
                         {peer_sdus} peer SDUs"
                    ));
                }
                _ => {}
            }
        }

        if sent < ERTM_PACKETS && echoes >= sent {
            match link.stack.l2cap_send(cid, &rust_sdu(sent)) {
                Ok(()) => sent += 1,
                Err(Error::WouldBlock) => {}
                Err(error) => return Err(format!("cannot send ERTM SDU {sent}: {error:?}")),
            }
        }

        if start.elapsed() >= timeout {
            return Err(format!(
                "ERTM exchange stalled after {echoes} echoes and {peer_sdus} peer SDUs; \
                 sent {sent}"
            ));
        }
    }

    let counters = link
        .stack
        .l2cap_ertm_counters(cid)
        .ok_or_else(|| "the ERTM channel has no counters".to_string())?;
    Ok(ErtmExchange { counters })
}

fn close_ertm_channel(
    link: &mut HciLink,
    clock: &Clock,
    cid: ChannelId,
    timeout: StdDuration,
) -> Result<(), String> {
    let _ = link.stack.l2cap_disconnect(cid);
    let mut events = Vec::new();
    let start = StdInstant::now();

    loop {
        service_ertm(link, clock, &mut events)?;
        if events
            .iter()
            .any(|event| matches!(event, ErtmEvent::Closed { cid: closed, .. } if *closed == cid))
        {
            return Ok(());
        }
        events.clear();
        if link.is_closed() {
            return Err("peer closed the transport before the channel closed".into());
        }
        if start.elapsed() >= timeout {
            return Err("the ERTM channel did not close in time".into());
        }
    }
}

/// Spawns the peer's raw ERTM service, brings up the link, and opens the
/// channel. The returned event buffer preserves SDUs that arrived while the
/// channel was completing configuration.
fn start_ertm_peer<B: Backend>() -> (Peer, HciLink, Clock, ChannelId, Vec<ErtmEvent>) {
    start_ertm_peer_with::<B>(
        SessionOptions::new(PeerRole::Ertm, PeerScenario::Stream)
            .packets(ERTM_PACKETS)
            .duration(StdDuration::from_secs(40)),
    )
}

fn start_ertm_peer_with<B: Backend>(
    options: SessionOptions,
) -> (Peer, HciLink, Clock, ChannelId, Vec<ErtmEvent>) {
    let InteropSession {
        peer,
        mut link,
        clock,
    } = B::start(options).expect("start peer");
    peer.signal_rust_ready().expect("signal rust ready");

    let mut events = Vec::new();
    let (_handle, cid) =
        open_ertm_channel(&mut link, &clock, StdDuration::from_secs(10), &mut events)
            .expect("the ERTM channel should open");
    (peer, link, clock, cid, events)
}

fn assert_ertm_outcome(outcome: &PeerOutcome) {
    outcome
        .require_success()
        .expect("the ERTM peer should succeed");
    assert_eq!(outcome.text("role"), Some("ertm"));
    assert!(
        outcome.bool("valid").expect("valid field"),
        "the peer reported an ERTM error: {:?}",
        outcome.text("error")
    );
    assert_eq!(
        outcome.u32("sdus_sent").expect("sdus_sent field"),
        ERTM_PACKETS,
        "the peer sent the wrong number of SDUs"
    );
    assert_eq!(
        outcome.u32("sdus_received").expect("sdus_received field"),
        ERTM_PACKETS,
        "the peer received the wrong number of SDUs"
    );
    assert_eq!(
        outcome.u32("bytes_sent").expect("bytes_sent field"),
        peer_bytes(),
        "the peer reported the wrong number of sent bytes"
    );
    assert_eq!(
        outcome.u32("bytes_received").expect("bytes_received field"),
        rust_bytes(),
        "the peer reported the wrong number of received bytes"
    );
    assert!(
        !outcome
            .bool("ertm_channel_open")
            .expect("ertm_channel_open field"),
        "the peer still reports an open ERTM channel"
    );
    let events = outcome.text("events").unwrap_or_default();
    assert!(
        event_count(events, "open") >= 1,
        "the peer did not report the ERTM channel opening: `{events}`"
    );
    assert!(
        event_count(events, "close") >= 1,
        "the peer did not report the ERTM channel closing: `{events}`"
    );
}

/// Our ERTM channel exchanges data with the peer.
pub fn ertm_channel_exchanges_data<B: Backend>() {
    let (mut peer, mut link, clock, cid, mut events) = start_ertm_peer::<B>();

    let info = link
        .stack
        .l2cap_channel(cid)
        .expect("the ERTM channel should still exist");
    assert_eq!(info.mode, L2capMode::EnhancedRetransmission);
    assert_eq!(info.local_mtu, 672);
    let remote = info.remote_ertm.expect("the peer did not configure ERTM");
    assert!(remote.fcs, "the peer disabled FCS");
    assert!(
        remote.mps >= ERTM_MPS,
        "the peer advertised an MPS smaller than ours: {}",
        remote.mps
    );
    assert_eq!(
        remote.tx_window, ERTM_TX_WINDOW,
        "unexpected remote TX window"
    );
    assert_eq!(
        remote.retransmission_timeout, 2_000,
        "unexpected remote retransmission timeout"
    );
    assert_eq!(
        remote.monitor_timeout, 12_000,
        "unexpected remote monitor timeout"
    );
    assert_eq!(info.remote_mtu, Some(672), "unexpected remote MTU");

    let result = exchange_ertm(
        &mut link,
        &clock,
        cid,
        StdDuration::from_secs(20),
        &mut events,
    )
    .expect("the ERTM exchange should complete");
    assert_eq!(
        result.counters.fcs_errors, 0,
        "the stack rejected ERTM frames: {:?}",
        result.counters
    );
    assert_eq!(
        result.counters.sequence_errors, 0,
        "the peer violated the ERTM sequence: {:?}",
        result.counters
    );

    close_ertm_channel(&mut link, &clock, cid, StdDuration::from_secs(10))
        .expect("the ERTM channel should close");
    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    assert_ertm_outcome(&outcome);
}

/// Our ERTM channel retransmits when the peer loses an I-frame.
pub fn ertm_channel_retransmits<B: Backend>() {
    let (mut peer, mut link, clock, cid, mut events) = start_ertm_peer::<B>();

    let info = link
        .stack
        .l2cap_channel(cid)
        .expect("the ERTM channel should still exist");
    let remote_cid = info.remote_cid.expect("the peer CID should be known");

    // Drop the first fragment of the first I-frame we send. The peer never sees
    // that frame, so only our retransmission can complete the SDU.
    link.drop_next_outgoing_acl(remote_cid, 1);

    let result = exchange_ertm(
        &mut link,
        &clock,
        cid,
        StdDuration::from_secs(20),
        &mut events,
    )
    .expect("the ERTM exchange should complete despite the drop");
    assert!(
        result.counters.retransmissions >= 1,
        "the stack did not retransmit the dropped I-frame: {:?}",
        result.counters
    );
    assert_eq!(
        result.counters.fcs_errors, 0,
        "the stack rejected ERTM frames: {:?}",
        result.counters
    );

    close_ertm_channel(&mut link, &clock, cid, StdDuration::from_secs(10))
        .expect("the ERTM channel should close");
    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    assert_ertm_outcome(&outcome);
}

// ---------------------------------------------------------------------------
// Peer configuration canaries
// ---------------------------------------------------------------------------
//
// The broader ACL fault matrix (loss, duplication, reordering, corruption,
// truncation, and hard disconnects) is exercised in-process by
// `bt-classic-tests`; these tests only vary what the independent peer
// advertises.

/// Our ERTM channel works when the peer advertises a smaller local MTU.
pub fn ertm_channel_uses_a_small_peer_mtu<B: Backend>() {
    let (mut peer, mut link, clock, cid, mut events) = start_ertm_peer_with::<B>(
        SessionOptions::new(PeerRole::Ertm, PeerScenario::Stream)
            .packets(ERTM_PACKETS)
            .duration(StdDuration::from_secs(40))
            .tuning(PeerTuning::default().ertm_mtu(500)),
    );

    let info = link
        .stack
        .l2cap_channel(cid)
        .expect("the ERTM channel should still exist");
    assert_eq!(
        info.remote_mtu,
        Some(500),
        "the stack did not record the peer's MTU"
    );

    let result = exchange_ertm(
        &mut link,
        &clock,
        cid,
        StdDuration::from_secs(20),
        &mut events,
    )
    .expect("the ERTM exchange should work with the peer's smaller MTU");
    assert_eq!(
        result.counters.fcs_errors, 0,
        "the stack rejected ERTM frames: {:?}",
        result.counters
    );

    close_ertm_channel(&mut link, &clock, cid, StdDuration::from_secs(10))
        .expect("the ERTM channel should close");
    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    assert_ertm_outcome(&outcome);
}

/// Our ERTM channel interoperates with a peer that disables FCS.
pub fn ertm_channel_survives_a_peer_without_fcs<B: Backend>() {
    let (mut peer, mut link, clock, cid, mut events) = start_ertm_peer_with::<B>(
        SessionOptions::new(PeerRole::Ertm, PeerScenario::Stream)
            .packets(ERTM_PACKETS)
            .duration(StdDuration::from_secs(40))
            .tuning(PeerTuning::default().ertm_fcs(false)),
    );

    let info = link
        .stack
        .l2cap_channel(cid)
        .expect("the ERTM channel should still exist");
    let remote = info.remote_ertm.expect("the peer did not configure ERTM");
    assert!(
        !remote.fcs,
        "the stack did not record the peer's FCS option"
    );

    let result = exchange_ertm(
        &mut link,
        &clock,
        cid,
        StdDuration::from_secs(20),
        &mut events,
    )
    .expect("the ERTM exchange should work without peer FCS");
    assert_eq!(
        result.counters.fcs_errors, 0,
        "the stack rejected ERTM frames: {:?}",
        result.counters
    );

    close_ertm_channel(&mut link, &clock, cid, StdDuration::from_secs(10))
        .expect("the ERTM channel should close");
    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    assert_ertm_outcome(&outcome);
}

/// Our ERTM channel accepts retransmissions from the peer.
pub fn ertm_channel_accepts_retransmissions<B: Backend>() {
    let (mut peer, mut link, clock, cid, mut events) = start_ertm_peer::<B>();

    // Drop the next I-frame the peer sends before the stack sees it. The peer
    // must retransmit it for the exchange to complete.
    link.drop_next_incoming_acl(cid.raw(), 1);

    let result = exchange_ertm(
        &mut link,
        &clock,
        cid,
        StdDuration::from_secs(20),
        &mut events,
    )
    .expect("the ERTM exchange should complete despite the drop");
    assert_eq!(
        result.counters.fcs_errors, 0,
        "the stack rejected ERTM frames: {:?}",
        result.counters
    );

    close_ertm_channel(&mut link, &clock, cid, StdDuration::from_secs(10))
        .expect("the ERTM channel should close");
    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    assert_ertm_outcome(&outcome);
}
