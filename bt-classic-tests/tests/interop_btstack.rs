//! Live A2DP interoperability tests against BlueKitchen BTstack.
//!
//! BTstack (`https://github.com/bluekitchen/btstack`) is an independent C
//! Bluetooth stack. Each test spawns `btstack_peer.py`, which builds a virtual
//! BR/EDR link out of two Bumble controllers: one serves the Rust stack over a
//! Unix socket, and BTstack's POSIX H4 transport is bridged to the other over a
//! PTY. Bumble supplies only the controller/baseband emulation; SDP, AVDTP,
//! RTP, and SBC on the peer side are all BTstack.
//!
//! These tests are `#[ignore]`d by default because they need Python, a pinned
//! Bumble installation, and a compiled BTstack peer. Prepare both with:
//!
//! ```text
//! bt-classic-tests/scripts/install-interop-bumble.sh
//! bt-classic-tests/scripts/build-interop-btstack.sh
//! ```
//!
//! Then run the tests:
//!
//! ```text
//! BT_INTEROP_PYTHON="$PWD/.interop-venv/bin/python" \
//! BT_INTEROP_PEER=bt-classic-tests/interop/btstack_peer.py \
//!     cargo test -p bt-classic-tests --test interop_btstack -- --ignored --test-threads=1
//! ```
//!
//! `BT_INTEROP_BTSTACK_BINARY` overrides the built peer path, which defaults to
//! `<repo>/.btstack-build/btstack_peer`.
//!
//! The assertions are semantic, not byte-identical: AVDTP lifecycle, RTP
//! sequence/timestamp progression, SBC frame counts, and decoded non-silent
//! PCM. BTstack's SSRC, timestamps, pacing, and bitpool choices legitimately
//! differ from ours.
//!
//! ## Known limitation
//!
//! The reverse direction uses BTstack's passive A2DP source (the acceptor
//! scenario): our sink discovers the BTstack Audio Source record through SDP
//! and drives AVDTP. BTstack cannot *initiate* against our sink yet because its
//! SDP client requires the AVDTP PSM to be encoded as a 16-bit integer
//! (`de_element_get_uint16`), while `bt-classic-core` currently minimizes
//! `Value::Uint(0x0019)` to one byte. Bumble accepts the shorter encoding;
//! BTstack reports `SDP_SERVICE_NOT_FOUND`. That is a real interoperability
//! finding, not a harness limitation.

#![cfg(unix)]

mod support;

use std::os::unix::net::UnixStream;
use std::time::{Duration as StdDuration, Instant as StdInstant};

use bt_classic_a2dp::{
    A2dpEvent, A2dpInput, A2dpSink, A2dpSource, SinkConfig, SourceConfig, SourceState, sdp,
};
use bt_classic_core::{ErtmParams, Instant, L2capModeMask, PsmPolicy, ScanEnable, StackConfig};
use bt_classic_sbc::{
    AllocationMethod, BitpoolPolicy, Blocks, Capabilities, ChannelMode, Config as SbcConfig,
    Preferences, SamplingFrequency, Subbands,
};

use support::interop::{
    Clock, HciLink, InteropProfile, PEER_ADDR, Peer, PeerOptions, PeerRole, PeerScenario,
    connect_encrypted, forward_sink, forward_source,
};

const PSM: u16 = 0x0019;

/// The number of RTP packets each live test exchanges.
const PACKETS: u32 = 60;

fn policy() -> PsmPolicy {
    PsmPolicy::manual(672)
        .with_accept_modes(L2capModeMask::BASIC.union(L2capModeMask::ENHANCED_RETRANSMISSION))
        .with_ertm(ErtmParams::default())
}

fn stack_config(incoming: bool) -> StackConfig {
    let mut config = StackConfig::default();
    config.sdp.server = Some(&sdp::A2DP_RECORDS);
    if incoming {
        // Our sink must answer pages from the BTstack source.
        config.scan_enable = ScanEnable::Page;
        config.auto_accept_connections = true;
    }
    config
}

fn narrow_sbc_config() -> SbcConfig {
    SbcConfig {
        frequency: SamplingFrequency::Hz44100,
        channel_mode: ChannelMode::JointStereo,
        blocks: Blocks::Sixteen,
        subbands: Subbands::Four,
        allocation: AllocationMethod::Loudness,
        bitpool: 41,
    }
}

fn narrow_sink_config() -> SinkConfig {
    let config = narrow_sbc_config();
    SinkConfig {
        local_capabilities: Capabilities::from_config(config),
        preferences: Preferences {
            frequency: config.frequency,
            channel_mode: config.channel_mode,
            blocks: config.blocks,
            subbands: config.subbands,
            allocation: config.allocation,
            bitpool: BitpoolPolicy::Fixed(config.bitpool),
        },
        ..SinkConfig::default()
    }
}

fn connect_link(peer: &Peer, incoming: bool, clock: &Clock) -> HciLink {
    let stream = UnixStream::connect(peer.socket_path()).expect("connect to peer HCI socket");
    let mut link = HciLink::new(
        stream,
        bt_classic_core::DefaultStack::new(stack_config(incoming)),
    )
    .expect("wrap HCI socket");
    link.stack.init(clock.now());
    link
}

fn wait_initialized(link: &mut HciLink, clock: &Clock, timeout: StdDuration) -> Result<(), String> {
    let start = StdInstant::now();
    while start.elapsed() < timeout {
        let now = clock.now();
        link.service(now, |_, _| Ok(()))?;
        if link.stack.is_initialized() {
            link.stack
                .register_psm(PSM, policy())
                .map_err(|error| format!("cannot register the AVDTP PSM: {error:?}"))?;
            return Ok(());
        }
        if link.is_closed() {
            return Err("peer closed the transport during initialization".into());
        }
    }
    Err(format!(
        "the stack did not initialize; stage {:?}",
        link.stack.init_stage()
    ))
}

fn pump_source(link: &mut HciLink, source: &mut A2dpSource, now: Instant) -> Result<(), String> {
    link.service(now, |now, event| forward_source(source, now, event))?;
    while let Some(action) = source.poll_action() {
        link.apply(now, action)?;
    }
    source.handle_timeout(now);
    while let Some(event) = source.poll_event() {
        if let A2dpEvent::Error(error) = event {
            return Err(format!("source reported {error:?}"));
        }
    }
    Ok(())
}

fn pump_sink_recording(
    link: &mut HciLink,
    sink: &mut A2dpSink,
    now: Instant,
    events: &mut Vec<A2dpEvent>,
) -> Result<(), String> {
    link.service(now, |now, event| forward_sink(sink, now, event))?;
    while let Some(action) = sink.poll_action() {
        link.apply(now, action)?;
    }
    sink.handle_timeout(now);
    while let Some(event) = sink.poll_event() {
        if let A2dpEvent::Error(error) = event {
            return Err(format!("sink reported {error:?}"));
        }
        events.push(event);
    }
    Ok(())
}

/// Fills the source's PCM ring with a non-silent stereo tone.
fn fill_pcm(source: &mut A2dpSource, phase: &mut u32) {
    let Some(codec) = source.codec() else {
        return;
    };
    if source.buffered_frames() >= 128 {
        return;
    }

    let frames = 256;
    let channels = codec.channels();
    let step = core::f64::consts::TAU * 1000.0 / f64::from(codec.sample_rate());
    let mut samples = [0i16; 1024];
    for frame in 0..frames {
        let value = (f64::from(*phase) * step).sin() * 8000.0;
        *phase = phase.wrapping_add(1);
        for channel in 0..channels {
            samples[frame * channels + channel] = value as i16;
        }
    }
    let _ = source.write_pcm(&samples[..frames * channels]);
}

fn wait_source_streaming(
    link: &mut HciLink,
    source: &mut A2dpSource,
    clock: &Clock,
    timeout: StdDuration,
) -> Result<(), String> {
    let start = StdInstant::now();
    while start.elapsed() < timeout {
        let now = clock.now();
        pump_source(link, source, now)?;
        if source.state() == SourceState::Streaming {
            return Ok(());
        }
        if link.is_closed() {
            return Err("peer closed the transport before streaming".into());
        }
    }
    Err(format!(
        "source did not start streaming; state={}",
        source.state_name()
    ))
}

fn wait_source_state(
    link: &mut HciLink,
    source: &mut A2dpSource,
    clock: &Clock,
    desired: SourceState,
    timeout: StdDuration,
) -> Result<(), String> {
    let start = StdInstant::now();
    while start.elapsed() < timeout {
        let now = clock.now();
        pump_source(link, source, now)?;
        if source.state() == desired {
            return Ok(());
        }
    }
    Err(format!(
        "source did not reach {desired:?}; state={}",
        source.state_name()
    ))
}

fn event_count(events: &str, name: &str) -> usize {
    events.split(',').filter(|event| *event == name).count()
}

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn our_source_streams_to_a_btstack_sink() {
    let clock = Clock::new();
    let mut peer = Peer::spawn(PeerOptions {
        role: PeerRole::Sink,
        scenario: PeerScenario::Stream,
        packets: PACKETS,
        duration: StdDuration::from_secs(30),
    })
    .expect("spawn BTstack peer");
    peer.wait_ready(StdDuration::from_secs(20))
        .expect("peer should become ready");

    let mut link = connect_link(&peer, false, &clock);
    wait_initialized(&mut link, &clock, StdDuration::from_secs(10)).expect("HCI initialization");
    peer.signal_rust_ready().expect("signal rust ready");

    let mut source = A2dpSource::new(SourceConfig::default()).expect("create source");
    let now = clock.now();
    source.connect(now, PEER_ADDR).expect("start A2DP source");
    link.stack.connect(now, PEER_ADDR).expect("page the peer");
    wait_source_streaming(&mut link, &mut source, &clock, StdDuration::from_secs(15))
        .expect("source should reach Streaming");

    let mut phase = 0u32;
    let deadline = StdInstant::now() + StdDuration::from_secs(15);
    while StdInstant::now() < deadline {
        let now = clock.now();
        pump_source(&mut link, &mut source, now).expect("pump source");
        fill_pcm(&mut source, &mut phase);
        if !link.has_pending_sends() {
            if let Some(tx) = source.poll_media() {
                let cid = tx.cid;
                let data = tx.data.to_vec();
                link.send_media(cid, &data).expect("send media");
            }
        }
        if u32::from(source.sequence()) >= PACKETS || link.is_closed() {
            break;
        }
    }

    // Let packets queued behind ACL backpressure reach BTstack before it exits.
    let grace = StdInstant::now() + StdDuration::from_secs(2);
    while StdInstant::now() < grace && !link.is_closed() {
        let now = clock.now();
        pump_source(&mut link, &mut source, now).expect("drain source");
    }

    let produced = u32::from(source.sequence());
    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    outcome
        .require_success()
        .expect("BTstack sink should succeed");

    assert_eq!(
        outcome.text("configured"),
        Some("true"),
        "BTstack did not configure a stream: {:?}",
        outcome.text("error")
    );
    assert_eq!(
        outcome.text("configured_codec"),
        Some("sbc"),
        "BTstack configured the wrong codec"
    );
    assert_eq!(
        outcome.text("streaming"),
        Some("true"),
        "BTstack did not receive Start"
    );
    assert!(
        outcome.bool("valid").expect("valid field"),
        "BTstack rejected the RTP stream: {:?}",
        outcome.text("error")
    );
    let received = outcome.u32("rtp_packets").expect("rtp_packets field");
    assert!(
        received >= PACKETS - 10,
        "BTstack received {received} of {produced} produced packets"
    );
    assert!(
        outcome.u32("sbc_frames").expect("sbc_frames field") > 0,
        "BTstack decoded no SBC frames"
    );
    assert!(
        outcome
            .u32("decoded_samples")
            .expect("decoded_samples field")
            > 0,
        "BTstack decoded no PCM samples"
    );
}

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn our_source_streams_to_an_encrypted_btstack_sink() {
    let clock = Clock::new();
    let mut peer = Peer::spawn_encrypted(PeerOptions {
        role: PeerRole::Sink,
        scenario: PeerScenario::Stream,
        packets: PACKETS,
        duration: StdDuration::from_secs(30),
    })
    .expect("spawn BTstack peer");
    peer.wait_ready(StdDuration::from_secs(20))
        .expect("peer should become ready");

    let mut link = connect_link(&peer, false, &clock);
    wait_initialized(&mut link, &clock, StdDuration::from_secs(10)).expect("HCI initialization");

    // Authenticate and encrypt the ACL before the stream starts. BTstack
    // auto-accepts SSP when the peer is started with `--encrypt`.
    let handle = connect_encrypted(&mut link, &clock, PEER_ADDR, StdDuration::from_secs(10))
        .expect("link should authenticate and encrypt");
    let security = link.stack.security(handle).expect("security state");
    assert!(
        security.authenticated,
        "link is not authenticated: {security:?}"
    );
    assert!(security.encrypted, "link is not encrypted: {security:?}");
    assert_eq!(security.key_size, 16, "unexpected key size: {security:?}");

    peer.signal_rust_ready().expect("signal rust ready");

    let mut source = A2dpSource::new(SourceConfig::default()).expect("create source");
    let now = clock.now();
    source.connect(now, PEER_ADDR).expect("start A2DP source");
    // The harness consumed the link's `Connected` event while securing it.
    source
        .handle_core_event(
            now,
            A2dpInput::Connected {
                handle,
                addr: PEER_ADDR,
            },
        )
        .expect("deliver connected event");

    wait_source_streaming(&mut link, &mut source, &clock, StdDuration::from_secs(15))
        .expect("source should reach Streaming");

    let mut phase = 0u32;
    let deadline = StdInstant::now() + StdDuration::from_secs(15);
    while StdInstant::now() < deadline {
        let now = clock.now();
        pump_source(&mut link, &mut source, now).expect("pump source");
        fill_pcm(&mut source, &mut phase);
        if !link.has_pending_sends() {
            if let Some(tx) = source.poll_media() {
                let cid = tx.cid;
                let data = tx.data.to_vec();
                link.send_media(cid, &data).expect("send media");
            }
        }
        if u32::from(source.sequence()) >= PACKETS || link.is_closed() {
            break;
        }
    }

    let grace = StdInstant::now() + StdDuration::from_secs(2);
    while StdInstant::now() < grace && !link.is_closed() {
        let now = clock.now();
        pump_source(&mut link, &mut source, now).expect("drain source");
    }

    assert!(
        link.stack
            .security(handle)
            .is_some_and(|state| state.encrypted),
        "the link stopped being encrypted while streaming"
    );

    let produced = u32::from(source.sequence());
    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    outcome
        .require_success()
        .expect("BTstack sink should succeed");

    assert!(
        outcome.bool("encrypted").expect("encrypted field"),
        "BTstack did not observe an encrypted link: {:?}",
        outcome.text("error")
    );
    let peer_events = outcome.text("events").unwrap_or_default();
    assert!(
        event_count(peer_events, "encryption") >= 1,
        "BTstack did not report an encryption change: `{peer_events}`"
    );
    assert_eq!(
        outcome.text("configured_codec"),
        Some("sbc"),
        "BTstack configured the wrong codec"
    );
    assert_eq!(
        outcome.text("streaming"),
        Some("true"),
        "BTstack did not receive Start"
    );
    assert!(
        outcome.bool("valid").expect("valid field"),
        "BTstack rejected the RTP stream: {:?}",
        outcome.text("error")
    );
    let received = outcome.u32("rtp_packets").expect("rtp_packets field");
    assert!(
        received >= PACKETS - 10,
        "BTstack received {received} of {produced} produced packets"
    );
    assert!(
        outcome.u32("sbc_frames").expect("sbc_frames field") > 0,
        "BTstack decoded no SBC frames"
    );
}

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn our_sink_connects_to_a_btstack_source() {
    let clock = Clock::new();
    let mut peer = Peer::spawn(PeerOptions {
        role: PeerRole::Source,
        scenario: PeerScenario::Acceptor,
        packets: PACKETS,
        duration: StdDuration::from_secs(30),
    })
    .expect("spawn BTstack peer");
    peer.wait_ready(StdDuration::from_secs(20))
        .expect("peer should become ready");

    let mut link = connect_link(&peer, false, &clock);
    wait_initialized(&mut link, &clock, StdDuration::from_secs(10)).expect("HCI initialization");

    // This is the sink-initiated path: our sink resolves the BTstack Audio
    // Source record through SDP, then drives Discover/GetCapabilities/
    // SetConfiguration/Open/Start while BTstack waits as the acceptor.
    let mut sink = A2dpSink::new(narrow_sink_config()).expect("create sink");
    sink.connect(clock.now(), PEER_ADDR)
        .expect("start A2DP sink");
    link.stack
        .connect(clock.now(), PEER_ADDR)
        .expect("page the peer");
    peer.signal_rust_ready().expect("signal rust ready");

    let mut events = Vec::new();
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

    let grace = StdInstant::now() + StdDuration::from_secs(2);
    while StdInstant::now() < grace && !link.is_closed() {
        let now = clock.now();
        pump_sink_recording(&mut link, &mut sink, now, &mut events).expect("drain sink");
        let read = sink.read_pcm(&mut pcm);
        non_silent += pcm[..read].iter().filter(|sample| **sample != 0).count() as u64;
    }

    let stats = sink.stats();
    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    outcome
        .require_success()
        .expect("BTstack source should succeed");

    assert_eq!(
        outcome.text("configured"),
        Some("true"),
        "BTstack did not accept our SetConfiguration: {:?}",
        outcome.text("error")
    );
    assert_eq!(
        outcome.text("streaming"),
        Some("true"),
        "BTstack did not receive Start: {:?}",
        outcome.text("error")
    );
    let peer_events = outcome.text("events").unwrap_or_default();
    assert!(
        event_count(peer_events, "configure") >= 1,
        "BTstack did not configure a stream: `{peer_events}`"
    );
    assert!(
        event_count(peer_events, "start") >= 1,
        "BTstack did not start the stream: `{peer_events}`"
    );
    let sent = outcome.u32("packets_sent").expect("packets_sent field");
    assert!(sent >= PACKETS - 10, "BTstack sent only {sent} packets");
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
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn our_sink_connects_to_an_encrypted_btstack_source() {
    let clock = Clock::new();
    let mut peer = Peer::spawn_encrypted(PeerOptions {
        role: PeerRole::Source,
        scenario: PeerScenario::Acceptor,
        packets: PACKETS,
        duration: StdDuration::from_secs(30),
    })
    .expect("spawn BTstack peer");
    peer.wait_ready(StdDuration::from_secs(20))
        .expect("peer should become ready");

    let mut link = connect_link(&peer, false, &clock);
    wait_initialized(&mut link, &clock, StdDuration::from_secs(10)).expect("HCI initialization");

    // Encrypt the link before the sink starts SDP and AVDTP. BTstack
    // auto-accepts SSP when the peer is started with `--encrypt`.
    let handle = connect_encrypted(&mut link, &clock, PEER_ADDR, StdDuration::from_secs(10))
        .expect("link should authenticate and encrypt");
    let security = link.stack.security(handle).expect("security state");
    assert!(
        security.authenticated,
        "link is not authenticated: {security:?}"
    );
    assert!(security.encrypted, "link is not encrypted: {security:?}");
    assert_eq!(security.key_size, 16, "unexpected key size: {security:?}");

    peer.signal_rust_ready().expect("signal rust ready");

    let mut sink = A2dpSink::new(narrow_sink_config()).expect("create sink");
    let now = clock.now();
    sink.connect(now, PEER_ADDR).expect("start A2DP sink");
    // The harness consumed the link's `Connected` event while securing it.
    sink.handle_core_event(
        now,
        A2dpInput::Connected {
            handle,
            addr: PEER_ADDR,
        },
    )
    .expect("deliver connected event");

    let mut events = Vec::new();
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

    let grace = StdInstant::now() + StdDuration::from_secs(2);
    while StdInstant::now() < grace && !link.is_closed() {
        let now = clock.now();
        pump_sink_recording(&mut link, &mut sink, now, &mut events).expect("drain sink");
        let read = sink.read_pcm(&mut pcm);
        non_silent += pcm[..read].iter().filter(|sample| **sample != 0).count() as u64;
    }

    assert!(
        link.stack
            .security(handle)
            .is_some_and(|state| state.encrypted),
        "the link stopped being encrypted while streaming"
    );

    let stats = sink.stats();
    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    outcome
        .require_success()
        .expect("BTstack source should succeed");

    assert!(
        outcome.bool("encrypted").expect("encrypted field"),
        "BTstack did not observe an encrypted link: {:?}",
        outcome.text("error")
    );
    let peer_events = outcome.text("events").unwrap_or_default();
    assert!(
        event_count(peer_events, "encryption") >= 1,
        "BTstack did not report an encryption change: `{peer_events}`"
    );
    assert_eq!(
        outcome.text("configured"),
        Some("true"),
        "BTstack did not accept our SetConfiguration: {:?}",
        outcome.text("error")
    );
    assert_eq!(
        outcome.text("streaming"),
        Some("true"),
        "BTstack did not receive Start: {:?}",
        outcome.text("error")
    );
    let sent = outcome.u32("packets_sent").expect("packets_sent field");
    assert!(sent >= PACKETS - 10, "BTstack sent only {sent} packets");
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
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn our_source_suspend_resume_and_close_against_a_btstack_sink() {
    let clock = Clock::new();
    let mut peer = Peer::spawn(PeerOptions {
        role: PeerRole::Sink,
        scenario: PeerScenario::Lifecycle,
        packets: PACKETS,
        duration: StdDuration::from_secs(30),
    })
    .expect("spawn BTstack peer");
    peer.wait_ready(StdDuration::from_secs(20))
        .expect("peer should become ready");

    let mut link = connect_link(&peer, false, &clock);
    wait_initialized(&mut link, &clock, StdDuration::from_secs(10)).expect("HCI initialization");
    peer.signal_rust_ready().expect("signal rust ready");

    let mut source = A2dpSource::new(SourceConfig::default()).expect("create source");
    let now = clock.now();
    source.connect(now, PEER_ADDR).expect("start A2DP source");
    link.stack.connect(now, PEER_ADDR).expect("page the peer");
    wait_source_streaming(&mut link, &mut source, &clock, StdDuration::from_secs(15))
        .expect("source should reach Streaming");

    let mut phase = 0u32;
    let mut stream_packets = 0u32;

    while stream_packets < PACKETS / 2 {
        let now = clock.now();
        pump_source(&mut link, &mut source, now).expect("pump source");
        fill_pcm(&mut source, &mut phase);
        if !link.has_pending_sends() {
            if let Some(tx) = source.poll_media() {
                let cid = tx.cid;
                let data = tx.data.to_vec();
                link.send_media(cid, &data).expect("send media");
            }
        }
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
        if !link.has_pending_sends() {
            if let Some(tx) = source.poll_media() {
                let cid = tx.cid;
                let data = tx.data.to_vec();
                link.send_media(cid, &data).expect("send media");
            }
        }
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
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    outcome
        .require_success()
        .expect("BTstack sink should succeed");

    let events = outcome.text("events").unwrap_or_default();
    assert!(
        event_count(events, "start") >= 2,
        "BTstack saw {} Start transitions, expected two: `{events}`",
        event_count(events, "start")
    );
    assert!(
        event_count(events, "suspend") >= 1,
        "BTstack saw no Suspend transition: `{events}`"
    );
    assert!(
        event_count(events, "close") >= 1,
        "BTstack saw no Close transition: `{events}`"
    );
    let received = outcome.u32("rtp_packets").expect("rtp_packets field");
    assert!(
        received >= PACKETS - 10,
        "BTstack received only {received} packets"
    );
}
