//! Live A2DP interoperability tests against Zephyr's classic host.
//!
//! Zephyr (`https://github.com/zephyrproject-rtos/zephyr`) is an independent
//! BR/EDR host. Each test spawns `zephyr_peer.py`, which runs the pinned Zephyr
//! application on `native_sim/native/64` and connects it to one of two Bumble
//! virtual controllers over the rootless `BT_USERCHAN` H4 Unix socket. Bumble
//! supplies only the controller/baseband emulation; SDP, AVDTP, RTP, and SBC on
//! the peer side are Zephyr.
//!
//! These tests are `#[ignore]`d by default because they need Python, a pinned
//! Bumble installation, and a built Zephyr peer. Prepare them with:
//!
//! ```text
//! bt-classic-tests/scripts/install-interop-bumble.sh
//! bt-classic-tests/scripts/build-interop-zephyr.sh
//! ```
//!
//! Then run the tests:
//!
//! ```text
//! BT_INTEROP_PYTHON="$PWD/.interop-venv/bin/python" \
//! BT_INTEROP_PEER=bt-classic-tests/interop/zephyr_peer.py \
//!     cargo test -p bt-classic-tests --test interop_zephyr -- --ignored --test-threads=1
//! ```
//!
//! `BT_INTEROP_ZEPHYR_BINARY` overrides the built `zephyr.exe`;
//! `BT_INTEROP_ZEPHYR_SOURCE_BINARY` and `BT_INTEROP_ZEPHYR_SINK_BINARY` allow
//! role-specific images.
//!
//! Zephyr's AVDTP L2CAP server requires `BT_SECURITY_L2`, so every Zephyr A2DP
//! scenario authenticates and encrypts the ACL first. That is a Zephyr limit,
//! not a harness choice; the peer is therefore always started with
//! `Peer::spawn_encrypted`.

#![cfg(unix)]

mod support;

use std::time::{Duration as StdDuration, Instant as StdInstant};

use bt_classic_a2dp::{
    A2dpEvent, A2dpInput, A2dpSink, A2dpSource, SinkConfig, SinkState, SourceConfig, SourceState,
};
use bt_classic_core::ConnHandle;
use bt_classic_sbc::{BitpoolPolicy, Preferences};

use support::a2dp::{
    InteropSession, PACKETS, SessionOptions, event_count, fill_pcm, pump_sink_recording,
    pump_source, send_media, wait_sink_streaming, wait_source_state, wait_source_streaming,
};
use support::interop::{
    Clock, HciLink, PEER_ADDR, Peer, PeerRole, PeerScenario, connect_encrypted,
};

fn sink_config() -> SinkConfig {
    // Zephyr's default SBC source endpoint advertises 16 blocks, 8 subbands,
    // loudness allocation, joint stereo, and 44.1/48 kHz. Its encoder runs at
    // 229 kbps in this peer and therefore emits bitpool 35; pin the sink's
    // preference to the same value so the negotiated and frame configs match.
    SinkConfig {
        preferences: Preferences {
            bitpool: BitpoolPolicy::Fixed(35),
            ..Preferences::default()
        },
        ..SinkConfig::default()
    }
}

/// Encrypts the link, tells Zephyr to proceed, and starts our source.
///
/// Zephyr requires an authenticated, encrypted link before it opens AVDTP, and
/// the harness consumes the `Connected` event while securing the link, so the
/// source receives it explicitly here.
fn start_source(link: &mut HciLink, clock: &Clock, peer: &Peer) -> (A2dpSource, ConnHandle) {
    let handle = connect_encrypted(link, clock, PEER_ADDR, StdDuration::from_secs(15))
        .expect("link should authenticate and encrypt");
    let security = link.stack.security(handle).expect("security state");
    assert!(
        security.authenticated,
        "link is not authenticated: {security:?}"
    );
    assert!(security.encrypted, "link is not encrypted: {security:?}");

    peer.signal_rust_ready().expect("signal rust ready");

    let mut source = A2dpSource::new(SourceConfig::default()).expect("create source");
    let now = clock.now();
    source.connect(now, PEER_ADDR).expect("start A2DP source");
    source
        .handle_core_event(
            now,
            A2dpInput::Connected {
                handle,
                addr: PEER_ADDR,
            },
        )
        .expect("deliver connected event");

    (source, handle)
}

#[test]
#[ignore = "requires a built Zephyr peer; see bt-classic-tests/scripts/build-interop-zephyr.sh"]
fn our_source_streams_to_a_zephyr_sink() {
    let InteropSession {
        mut peer,
        mut link,
        clock,
    } = InteropSession::start_with(
        SessionOptions::new(PeerRole::Sink, PeerScenario::Stream).encrypted(),
    )
    .expect("start Zephyr peer");

    let (mut source, _handle) = start_source(&mut link, &clock, &peer);
    wait_source_streaming(&mut link, &mut source, &clock, StdDuration::from_secs(20))
        .expect("source should reach Streaming");

    let mut phase = 0u32;
    let deadline = StdInstant::now() + StdDuration::from_secs(20);
    while StdInstant::now() < deadline {
        let now = clock.now();
        pump_source(&mut link, &mut source, now).expect("pump source");
        fill_pcm(&mut source, &mut phase);
        let _ = send_media(&mut link, &mut source).expect("send media");
        if u32::from(source.sequence()) >= PACKETS || link.is_closed() {
            break;
        }
    }

    let grace = StdInstant::now() + StdDuration::from_secs(2);
    while StdInstant::now() < grace && !link.is_closed() {
        let now = clock.now();
        pump_source(&mut link, &mut source, now).expect("drain source");
    }

    let produced = u32::from(source.sequence());
    let outcome = peer
        .finish(StdDuration::from_secs(15))
        .expect("peer should finish");
    outcome
        .require_success()
        .expect("Zephyr sink should succeed");

    assert!(
        outcome.bool("encrypted").expect("encrypted field"),
        "Zephyr did not observe an encrypted link: {:?}",
        outcome.text("error")
    );
    assert_eq!(outcome.text("configured_codec"), Some("sbc"));
    assert_eq!(outcome.text("streaming"), Some("true"));
    assert!(
        outcome.bool("valid").expect("valid field"),
        "Zephyr rejected the RTP stream: {:?}",
        outcome.text("error")
    );
    let received = outcome.u32("rtp_packets").expect("rtp_packets field");
    assert!(
        received >= PACKETS - 10,
        "Zephyr received {received} of {produced} produced packets"
    );
    assert!(
        outcome.u32("sbc_frames").expect("sbc_frames field") > 0,
        "Zephyr decoded no SBC frames"
    );
    assert!(
        outcome
            .u32("decoded_samples")
            .expect("decoded_samples field")
            > 0,
        "Zephyr decoded no PCM samples"
    );
    assert!(
        outcome.bool("delay_sent").unwrap_or(false),
        "Zephyr sink sent no delay report: {:?}",
        outcome.text("error")
    );
}

#[test]
#[ignore = "requires a built Zephyr peer; see bt-classic-tests/scripts/build-interop-zephyr.sh"]
fn a_zephyr_source_connects_directly_and_streams_to_our_sink() {
    let InteropSession {
        mut peer,
        mut link,
        clock,
    } = InteropSession::start_with(
        SessionOptions::new(PeerRole::Source, PeerScenario::DirectConnect)
            .encrypted()
            .incoming(),
    )
    .expect("start Zephyr peer");

    // Zephyr requires an authenticated, encrypted link before it opens AVDTP.
    // Its host initiates the SSP procedure; answer the prompts.
    link.answer_security(true);

    let mut sink = A2dpSink::new(sink_config()).expect("create sink");
    sink.listen(clock.now()).expect("sink should listen");
    peer.signal_rust_ready().expect("signal rust ready");

    let mut events = wait_sink_streaming(&mut link, &mut sink, &clock, StdDuration::from_secs(25))
        .expect("sink should reach Streaming");
    assert_eq!(sink.state(), SinkState::Streaming);

    let mut pcm = [0i16; 2048];
    let mut non_silent = 0u64;
    let deadline = StdInstant::now() + StdDuration::from_secs(20);
    while StdInstant::now() < deadline {
        let now = clock.now();
        pump_sink_recording(&mut link, &mut sink, now, &mut events).expect("pump sink");
        let read = sink.read_pcm(&mut pcm);
        non_silent += pcm[..read].iter().filter(|sample| **sample != 0).count() as u64;
        if sink.stats().received >= PACKETS || link.is_closed() {
            break;
        }
    }

    let grace = StdInstant::now() + StdDuration::from_secs(1);
    while StdInstant::now() < grace && !link.is_closed() {
        let now = clock.now();
        pump_sink_recording(&mut link, &mut sink, now, &mut events).expect("drain sink");
        let read = sink.read_pcm(&mut pcm);
        non_silent += pcm[..read].iter().filter(|sample| **sample != 0).count() as u64;
    }

    let stats = sink.stats();
    let outcome = peer
        .finish(StdDuration::from_secs(15))
        .expect("peer should finish");
    outcome
        .require_success()
        .expect("Zephyr source should succeed");

    assert!(
        outcome.bool("encrypted").expect("encrypted field"),
        "Zephyr did not observe an encrypted link: {:?}",
        outcome.text("error")
    );
    assert_eq!(outcome.text("configured"), Some("true"));
    assert_eq!(outcome.text("streaming"), Some("true"));
    let events_text = outcome.text("events").unwrap_or_default();
    assert!(
        event_count(events_text, "start") >= 1,
        "Zephyr saw no Start transition: `{events_text}`"
    );
    let sent = outcome.u32("packets_sent").expect("packets_sent field");
    assert!(sent >= PACKETS - 10, "Zephyr sent only {sent} packets");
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

#[test]
#[ignore = "requires a built Zephyr peer; see bt-classic-tests/scripts/build-interop-zephyr.sh"]
fn our_source_suspend_resume_and_close_against_a_zephyr_sink() {
    let InteropSession {
        mut peer,
        mut link,
        clock,
    } = InteropSession::start_with(
        SessionOptions::new(PeerRole::Sink, PeerScenario::Lifecycle).encrypted(),
    )
    .expect("start Zephyr peer");

    let (mut source, _handle) = start_source(&mut link, &clock, &peer);
    wait_source_streaming(&mut link, &mut source, &clock, StdDuration::from_secs(20))
        .expect("source should reach Streaming");

    let mut phase = 0u32;
    let mut stream_packets = 0u32;

    while stream_packets < PACKETS / 2 {
        let now = clock.now();
        pump_source(&mut link, &mut source, now).expect("pump source");
        fill_pcm(&mut source, &mut phase);
        let _ = send_media(&mut link, &mut source).expect("send media");
        stream_packets = u32::from(source.sequence());
    }

    source.suspend(clock.now()).expect("suspend stream");
    wait_source_state(
        &mut link,
        &mut source,
        &clock,
        SourceState::Suspended,
        StdDuration::from_secs(10),
    )
    .expect("source should suspend");

    let quiet = StdInstant::now() + StdDuration::from_millis(200);
    while StdInstant::now() < quiet {
        let now = clock.now();
        pump_source(&mut link, &mut source, now).expect("pump suspended source");
    }

    source.resume(clock.now()).expect("resume stream");
    wait_source_streaming(&mut link, &mut source, &clock, StdDuration::from_secs(10))
        .expect("source should resume");

    while stream_packets < PACKETS {
        let now = clock.now();
        pump_source(&mut link, &mut source, now).expect("pump source");
        fill_pcm(&mut source, &mut phase);
        let _ = send_media(&mut link, &mut source).expect("send media");
        stream_packets = u32::from(source.sequence());
    }

    source.close(clock.now()).expect("close stream");
    let close_window = StdInstant::now() + StdDuration::from_millis(500);
    while StdInstant::now() < close_window {
        let now = clock.now();
        pump_source(&mut link, &mut source, now).expect("pump close");
    }
    let _ = source.disconnect(clock.now());
    let finish_window = StdInstant::now() + StdDuration::from_millis(500);
    while StdInstant::now() < finish_window {
        let now = clock.now();
        pump_source(&mut link, &mut source, now).expect("pump disconnect");
        if link.is_closed() {
            break;
        }
    }

    let outcome = peer
        .finish(StdDuration::from_secs(15))
        .expect("peer should finish");
    outcome
        .require_success()
        .expect("Zephyr sink should succeed");

    assert!(
        outcome.bool("encrypted").expect("encrypted field"),
        "Zephyr did not observe an encrypted link: {:?}",
        outcome.text("error")
    );
    let events = outcome.text("events").unwrap_or_default();
    assert!(
        event_count(events, "start") >= 2,
        "Zephyr saw {} Start transitions, expected two: `{events}`",
        event_count(events, "start")
    );
    assert!(
        event_count(events, "suspend") >= 1,
        "Zephyr saw no Suspend transition: `{events}`"
    );
    assert!(
        event_count(events, "close") >= 1,
        "Zephyr saw no Close transition: `{events}`"
    );
    let received = outcome.u32("rtp_packets").expect("rtp_packets field");
    assert!(
        received >= PACKETS - 10,
        "Zephyr received only {received} packets"
    );
}
