//! Peer lifecycle helpers: starting a facade, driving the link, and draining.

use std::time::{Duration as StdDuration, Instant as StdInstant};

use bt_classic_a2dp::{A2dpEvent, A2dpSink, A2dpSource, SinkConfig, SourceConfig};
use bt_classic_core::Event as CoreEvent;
use bt_classic_tests::support::pcm::pcm_ring_i16;
use bt_core::{ConnHandle, Instant, Role};

use super::super::a2dp::{
    InteropSession, fill_pcm, page_peer, pump_sink_recording, pump_source, send_media,
    wait_sink_streaming, wait_source_streaming,
};
use super::super::interop::{PEER_ADDR, PeerOutcome, connect_encrypted};
use super::Backend;

pub(super) const CONNECT_TIMEOUT: StdDuration = StdDuration::from_secs(10);
pub(super) const STREAM_TIMEOUT: StdDuration = StdDuration::from_secs(20);
/// Long enough for a peer whose scenario only finishes at its configured
/// deadline (the Zephyr `signaling` scenario does this when no media is sent).
const FINISH_TIMEOUT: StdDuration = StdDuration::from_secs(35);

pub(super) fn finish_peer(session: &mut InteropSession) -> PeerOutcome {
    session
        .peer
        .finish(FINISH_TIMEOUT)
        .expect("peer should finish")
}

pub(super) fn require_success(outcome: &PeerOutcome) {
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
pub(super) fn start_source<B: Backend>(
    mut session: InteropSession,
    config: SourceConfig,
    secure: bool,
) -> Result<(InteropSession, A2dpSource<'static>, Option<ConnHandle>), String> {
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
    let mut source = A2dpSource::new(
        config,
        pcm_ring_i16(bt_classic_a2dp::source::DEFAULT_PCM_SAMPLES),
    )
    .map_err(|error| format!("create source: {error:?}"))?;
    let now = session.clock.now();
    source
        .connect(now, PEER_ADDR)
        .map_err(|error| format!("start source: {error:?}"))?;
    match handle {
        Some(handle) => source
            .handle_core_event(
                now,
                &CoreEvent::Connected {
                    handle,
                    addr: PEER_ADDR,
                    role: Role::Central,
                    encryption: Default::default(),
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
pub(super) fn start_direct_source<B: Backend>(
    mut session: InteropSession,
    config: SourceConfig,
) -> Result<(InteropSession, A2dpSource<'static>, Option<ConnHandle>), String> {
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

    let mut source = A2dpSource::new(
        config,
        pcm_ring_i16(bt_classic_a2dp::source::DEFAULT_PCM_SAMPLES),
    )
    .map_err(|error| format!("create source: {error:?}"))?;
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
pub(super) fn start_sink<B: Backend>(
    mut session: InteropSession,
    config: SinkConfig,
    direct: bool,
    secure: bool,
) -> Result<
    (
        InteropSession,
        A2dpSink<'static>,
        Vec<A2dpEvent>,
        Option<ConnHandle>,
    ),
    String,
> {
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

        let mut sink = A2dpSink::new(
            config,
            pcm_ring_i16(bt_classic_a2dp::sink::DEFAULT_PCM_SAMPLES),
        )
        .map_err(|error| format!("create sink: {error:?}"))?;
        let now = session.clock.now();
        if direct {
            sink.connect_direct(now, secured, PEER_ADDR)
                .map_err(|error| format!("connect directly: {error:?}"))?;
        } else {
            sink.connect(now, PEER_ADDR)
                .map_err(|error| format!("start sink: {error:?}"))?;
            sink.handle_core_event(
                now,
                &CoreEvent::Connected {
                    handle: secured,
                    addr: PEER_ADDR,
                    role: Role::Central,
                    encryption: Default::default(),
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
        let mut sink = A2dpSink::new(
            config,
            pcm_ring_i16(bt_classic_a2dp::sink::DEFAULT_PCM_SAMPLES),
        )
        .map_err(|error| format!("create sink: {error:?}"))?;
        sink.connect_direct(session.clock.now(), page, PEER_ADDR)
            .map_err(|error| format!("connect directly: {error:?}"))?;
        let initial =
            wait_sink_streaming(&mut session.link, &mut sink, &session.clock, STREAM_TIMEOUT)?;
        events.extend(initial);
        return Ok((session, sink, events, handle));
    }

    let mut sink = A2dpSink::new(
        config,
        pcm_ring_i16(bt_classic_a2dp::sink::DEFAULT_PCM_SAMPLES),
    )
    .map_err(|error| format!("create sink: {error:?}"))?;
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
pub(super) fn listen_sink<B: Backend>(
    mut session: InteropSession,
    config: SinkConfig,
) -> Result<(InteropSession, A2dpSink<'static>, Vec<A2dpEvent>), String> {
    if B::REQUIRES_LINK_ENCRYPTION {
        session.link.answer_security(true);
    }
    let mut sink = A2dpSink::new(
        config,
        pcm_ring_i16(bt_classic_a2dp::sink::DEFAULT_PCM_SAMPLES),
    )
    .map_err(|error| format!("create sink: {error:?}"))?;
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
pub(super) fn page_for_session<B: Backend>(
    session: &mut InteropSession,
) -> Result<ConnHandle, String> {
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
pub(super) fn stream_source_packets(
    session: &mut InteropSession,
    source: &mut A2dpSource<'_>,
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
pub(super) fn drain_source(
    session: &mut InteropSession,
    source: &mut A2dpSource<'_>,
    duration: StdDuration,
) {
    let grace = StdInstant::now() + duration;
    while StdInstant::now() < grace && !session.link.is_closed() {
        let now = session.clock.now();
        pump_source(&mut session.link, source, now).expect("drain source");
    }
}

/// Reports a 1500 (100 µs) delay from our sink once it is streaming, when the
/// peer is known to consume delay reports.
fn maybe_report_delay<B: Backend>(
    sink: &mut A2dpSink<'_>,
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
pub(super) fn run_sink<B: Backend>(
    session: &mut InteropSession,
    sink: &mut A2dpSink<'_>,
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
