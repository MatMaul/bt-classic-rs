//! A peer source against our A2DP sink.

use std::time::{Duration as StdDuration, Instant as StdInstant};

use bt_classic_a2dp::{A2dpEvent, SinkState};
use bt_classic_sbc::SamplingFrequency;

use super::super::a2dp::{PACKETS, SessionOptions, event_count, pump_sink_recording};
use super::super::interop::{PeerRole, PeerScenario};
use super::Backend;
use super::assertions::{
    assert_configured_codec, assert_delay_received, assert_encrypted_outcome, assert_sink_stream,
    assert_source_media,
};
use super::session::{
    STREAM_TIMEOUT, finish_peer, listen_sink, require_success, run_sink, start_sink,
};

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

    assert_configured_codec::<B>(&outcome, "sbc");
    assert_source_media::<B>(&outcome);
    assert_sink_stream::<B>(&outcome, &stats, &events, non_silent, PACKETS - 10);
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
    if B::REPORTS.sdp_version
        && let Some(version) = outcome.text("sdp_version")
    {
        assert_eq!(
            version,
            "1.3",
            "{} did not resolve our Audio Sink record through SDP",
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

    assert_sink_stream::<B>(&outcome, &stats, &events, non_silent, PACKETS - 10);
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
            if let A2dpEvent::Configured { codec, .. } = event
                && codec.sbc.frequency == SamplingFrequency::Hz48000
            {
                saw_48k = true;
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
            .is_some_and(|state| state.encrypted()),
        "the link stopped being encrypted while streaming"
    );

    let stats = sink.stats();
    let outcome = finish_peer(&mut session);
    require_success(&outcome);

    assert_encrypted_outcome::<B>(&outcome);
    assert_source_media::<B>(&outcome);
    assert_sink_stream::<B>(&outcome, &stats, &events, non_silent, PACKETS - 10);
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
