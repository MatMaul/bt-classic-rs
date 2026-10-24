//! Live A2DP interoperability tests against Bumble.
//!
//! Bumble is an independent, pure-Python Bluetooth stack. Each test spawns
//! `bumble_peer.py`, connects its HCI controller over a Unix socket, and drives
//! `bt-classic-core` through the same H4 framing a real transport would use.
//!
//! These tests are `#[ignore]`d by default because they need Python and a
//! pinned Bumble installation. Install it once with:
//!
//! ```text
//! bt-classic-tests/scripts/install-interop-bumble.sh
//! ```
//!
//! Then run the tests against the resulting environment:
//!
//! ```text
//! BT_INTEROP_PYTHON="$PWD/.interop-venv/bin/python" \
//! BT_INTEROP_PEER=bt-classic-tests/interop/bumble_peer.py \
//!     cargo test -p bt-classic-tests --test interop_bumble -- --ignored --test-threads=1
//! ```
//!
//! The tests assert semantics, not byte identity: AVDTP state transitions, RTP
//! sequence/timestamp advance, SBC framing, and decoded PCM. They deliberately
//! do not compare RTP packets or PCM sample-for-sample with Bumble.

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
    Clock, HciLink, InteropProfile, PEER_ADDR, Peer, PeerOptions, PeerOutcome, PeerRole,
    PeerScenario, connect_encrypted, forward_sink, forward_source,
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
        // Our sink must answer pages from the Bumble source.
        config.scan_enable = ScanEnable::Page;
        config.auto_accept_connections = true;
    }
    config
}

/// The narrow SBC configuration matching the Bumble peer's committed frames.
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
    if let Some(event) = source.poll_event() {
        if let A2dpEvent::Error(error) = event {
            return Err(format!("source reported {error:?}"));
        }
        // Drain the remaining events so the queue cannot fill under load.
        while source.poll_event().is_some() {}
    }
    Ok(())
}

fn pump_sink(link: &mut HciLink, sink: &mut A2dpSink, now: Instant) -> Result<(), String> {
    link.service(now, |now, event| forward_sink(sink, now, event))?;
    while let Some(action) = sink.poll_action() {
        link.apply(now, action)?;
    }
    sink.handle_timeout(now);
    while let Some(event) = sink.poll_event() {
        if let A2dpEvent::Error(error) = event {
            return Err(format!("sink reported {error:?}"));
        }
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

/// Pumps a sink while recording the application events it reports.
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

/// Runs our source against a Bumble sink and returns both sides' observations.
fn stream_our_source(scenario: PeerScenario, config: SourceConfig) -> (PeerOutcome, u32) {
    let clock = Clock::new();
    let mut peer = Peer::spawn(PeerOptions {
        role: PeerRole::Sink,
        scenario,
        packets: PACKETS,
        duration: StdDuration::from_secs(30),
    })
    .expect("spawn Bumble peer");
    peer.wait_ready(StdDuration::from_secs(10))
        .expect("peer should become ready");

    let mut link = connect_link(&peer, false, &clock);
    wait_initialized(&mut link, &clock, StdDuration::from_secs(10)).expect("HCI initialization");
    peer.signal_rust_ready().expect("signal rust ready");

    let mut source = A2dpSource::new(config).expect("create source");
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

    let grace = StdInstant::now() + StdDuration::from_secs(2);
    while StdInstant::now() < grace && !link.is_closed() {
        let now = clock.now();
        pump_source(&mut link, &mut source, now).expect("drain source");
    }

    let produced = u32::from(source.sequence());
    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    (outcome, produced)
}

#[test]
#[ignore = "requires Python and a pinned Bumble install; see bt-classic-tests/scripts/install-interop-bumble.sh"]
fn our_source_streams_to_a_bumble_sink() {
    let clock = Clock::new();
    let mut peer = Peer::spawn(PeerOptions {
        role: PeerRole::Sink,
        scenario: PeerScenario::Stream,
        packets: PACKETS,
        duration: StdDuration::from_secs(30),
    })
    .expect("spawn Bumble peer");
    peer.wait_ready(StdDuration::from_secs(10))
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

        if u32::from(source.sequence()) >= PACKETS {
            break;
        }
        if link.is_closed() {
            break;
        }
    }

    // Keep servicing the stack briefly so packets queued behind ACL
    // backpressure reach the peer before it exits.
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
        .expect("Bumble sink should succeed");
    assert_eq!(
        outcome.text("sdp_version"),
        Some("1.3"),
        "Bumble did not resolve our Audio Source record: {:?}",
        outcome.text("sdp_error")
    );
    assert!(
        outcome
            .bool("sdp_source_class")
            .expect("sdp_source_class field"),
        "our record does not advertise the Audio Source service class"
    );
    assert!(
        !outcome
            .bool("sdp_sink_class")
            .expect("sdp_sink_class field"),
        "our Audio Source record also advertises the Audio Sink class"
    );
    assert_eq!(
        outcome.u32("sdp_avdtp_psm").expect("sdp_avdtp_psm field"),
        0x0019,
        "our Audio Source record advertises the wrong AVDTP PSM"
    );
    let features = outcome.u32("sdp_features").expect("sdp_features field");
    assert!(
        features & 0x0001 != 0,
        "our Audio Source record does not advertise the Player feature: 0x{features:04x}"
    );
    assert!(
        outcome.bool("valid").expect("valid field"),
        "Bumble rejected the RTP stream: {:?}",
        outcome.text("error")
    );
    let received = outcome.u32("rtp_packets").expect("rtp_packets field");
    assert!(
        received >= PACKETS - 10,
        "Bumble received {received} of {produced} produced packets"
    );
    assert!(produced >= PACKETS - 10, "source produced only {produced}");
    assert!(
        source.sequence() > 0,
        "source did not produce any media packets"
    );
}

#[test]
#[ignore = "requires Python and a pinned Bumble install; see bt-classic-tests/scripts/install-interop-bumble.sh"]
fn our_source_streams_narrowband_to_a_bumble_sink() {
    let (outcome, produced) = stream_our_source(PeerScenario::NarrowSink, SourceConfig::default());
    outcome
        .require_success()
        .expect("Bumble narrowband sink should succeed");

    assert_eq!(outcome.text("configured_codec"), Some("sbc"));
    assert!(
        outcome.bool("valid").expect("valid field"),
        "Bumble rejected the narrowband RTP stream: {:?}",
        outcome.text("error")
    );
    let received = outcome.u32("rtp_packets").expect("rtp_packets field");
    assert!(
        received >= PACKETS - 10,
        "Bumble received {received} of {produced} produced packets"
    );
    assert!(produced >= PACKETS - 10, "source produced only {produced}");
}

#[test]
#[ignore = "requires Python and a pinned Bumble install; see bt-classic-tests/scripts/install-interop-bumble.sh"]
fn our_source_streams_to_an_encrypted_bumble_sink() {
    let clock = Clock::new();
    let mut peer = Peer::spawn_encrypted(PeerOptions {
        role: PeerRole::Sink,
        scenario: PeerScenario::Stream,
        packets: PACKETS,
        duration: StdDuration::from_secs(30),
    })
    .expect("spawn Bumble peer");
    peer.wait_ready(StdDuration::from_secs(10))
        .expect("peer should become ready");

    let mut link = connect_link(&peer, false, &clock);
    wait_initialized(&mut link, &clock, StdDuration::from_secs(10)).expect("HCI initialization");

    // Authenticate and encrypt the ACL before the stream starts, so the whole
    // AVDTP/RTP exchange runs over an encrypted link.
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
        .expect("Bumble sink should succeed");

    assert!(
        outcome.bool("encrypted").expect("encrypted field"),
        "Bumble did not observe an encrypted link: {:?}",
        outcome.text("error")
    );
    assert_eq!(
        outcome
            .u32("encryption_key_size")
            .expect("encryption_key_size field"),
        16
    );
    assert_eq!(
        outcome.text("configured_codec"),
        Some("sbc"),
        "Bumble configured the wrong codec"
    );
    assert_eq!(
        outcome.text("streaming"),
        Some("true"),
        "Bumble did not receive Start"
    );
    assert!(
        outcome.bool("valid").expect("valid field"),
        "Bumble rejected the RTP stream: {:?}",
        outcome.text("error")
    );
    let received = outcome.u32("rtp_packets").expect("rtp_packets field");
    assert!(
        received >= PACKETS - 10,
        "Bumble received {received} of {produced} produced packets"
    );
    assert!(produced >= PACKETS - 10, "source produced only {produced}");
}

#[test]
#[ignore = "requires Python and a pinned Bumble install; see bt-classic-tests/scripts/install-interop-bumble.sh"]
fn a_bumble_source_streams_to_our_sink() {
    let clock = Clock::new();
    let mut peer = Peer::spawn(PeerOptions {
        role: PeerRole::Source,
        scenario: PeerScenario::Stream,
        packets: PACKETS,
        duration: StdDuration::from_secs(30),
    })
    .expect("spawn Bumble peer");
    peer.wait_ready(StdDuration::from_secs(10))
        .expect("peer should become ready");

    let mut link = connect_link(&peer, true, &clock);
    wait_initialized(&mut link, &clock, StdDuration::from_secs(10)).expect("HCI initialization");

    let mut sink = A2dpSink::new(narrow_sink_config()).expect("create sink");
    sink.listen(clock.now()).expect("listen for a stream");
    peer.signal_rust_ready().expect("signal rust ready");

    let mut pcm = [0i16; 2048];
    let mut non_silent = 0u64;
    let deadline = StdInstant::now() + StdDuration::from_secs(20);
    while StdInstant::now() < deadline {
        let now = clock.now();
        pump_sink(&mut link, &mut sink, now).expect("pump sink");
        let read = sink.read_pcm(&mut pcm);
        non_silent += pcm[..read].iter().filter(|sample| **sample != 0).count() as u64;

        if sink.stats().received >= PACKETS || link.is_closed() {
            break;
        }
    }

    // Drain packets that may still be in flight while the peer closes.
    let grace = StdInstant::now() + StdDuration::from_secs(2);
    while StdInstant::now() < grace && !link.is_closed() {
        let now = clock.now();
        pump_sink(&mut link, &mut sink, now).expect("drain sink");
        let read = sink.read_pcm(&mut pcm);
        non_silent += pcm[..read].iter().filter(|sample| **sample != 0).count() as u64;
    }

    let stats = sink.stats();
    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    outcome
        .require_success()
        .expect("Bumble source should succeed");
    assert_eq!(
        outcome.text("sdp_version"),
        Some("1.3"),
        "Bumble did not resolve our Audio Sink record through SDP"
    );
    assert_eq!(stats.malformed, 0, "sink rejected malformed media");
    assert_eq!(stats.lost, 0, "sink reported lost media: {stats:?}");
    assert!(
        stats.received >= PACKETS - 10,
        "sink received only {} packets: {stats:?}",
        stats.received
    );
    assert!(non_silent > 0, "the sink decoded only silence: {stats:?}");
    assert!(
        outcome.text("configured") == Some("true"),
        "Bumble did not configure the stream: {:?}",
        outcome.text("error")
    );
}

#[test]
#[ignore = "requires Python and a pinned Bumble install; see bt-classic-tests/scripts/install-interop-bumble.sh"]
fn our_sink_connects_to_a_bumble_source() {
    let clock = Clock::new();
    let mut peer = Peer::spawn(PeerOptions {
        role: PeerRole::Source,
        scenario: PeerScenario::Acceptor,
        packets: PACKETS,
        duration: StdDuration::from_secs(30),
    })
    .expect("spawn Bumble peer");
    peer.wait_ready(StdDuration::from_secs(10))
        .expect("peer should become ready");

    let mut link = connect_link(&peer, false, &clock);
    wait_initialized(&mut link, &clock, StdDuration::from_secs(10)).expect("HCI initialization");

    // This is the sink-initiated path: our sink resolves the Bumble source
    // through SDP, then drives Discover/GetCapabilities/SetConfiguration/Open/
    // Start while Bumble's LocalSource waits as the acceptor.
    let mut sink = A2dpSink::new(narrow_sink_config()).expect("create sink");
    sink.connect(clock.now(), PEER_ADDR)
        .expect("start A2DP sink");
    link.stack
        .connect(clock.now(), PEER_ADDR)
        .expect("page the peer");
    peer.signal_rust_ready().expect("signal rust ready");

    let mut pcm = [0i16; 2048];
    let mut non_silent = 0u64;
    let deadline = StdInstant::now() + StdDuration::from_secs(20);
    while StdInstant::now() < deadline {
        let now = clock.now();
        pump_sink(&mut link, &mut sink, now).expect("pump sink");
        let read = sink.read_pcm(&mut pcm);
        non_silent += pcm[..read].iter().filter(|sample| **sample != 0).count() as u64;

        if sink.stats().received >= PACKETS || link.is_closed() {
            break;
        }
    }

    // Drain packets that may still be in flight while the peer closes.
    let grace = StdInstant::now() + StdDuration::from_secs(2);
    while StdInstant::now() < grace && !link.is_closed() {
        let now = clock.now();
        pump_sink(&mut link, &mut sink, now).expect("drain sink");
        let read = sink.read_pcm(&mut pcm);
        non_silent += pcm[..read].iter().filter(|sample| **sample != 0).count() as u64;
    }

    let stats = sink.stats();
    let outcome = peer
        .finish(StdDuration::from_secs(10))
        .expect("peer should finish");
    outcome
        .require_success()
        .expect("Bumble source should succeed");
    assert_eq!(
        outcome.text("configured"),
        Some("true"),
        "Bumble did not accept our SetConfiguration: {:?}",
        outcome.text("error")
    );
    assert_eq!(
        outcome.text("streaming"),
        Some("true"),
        "Bumble did not receive Start: {:?}",
        outcome.text("error")
    );
    assert_eq!(
        outcome.text("configured_codec"),
        Some("sbc"),
        "the sink configured the wrong codec"
    );
    let sent = outcome.u32("packets_sent").expect("packets_sent field");
    assert!(sent >= PACKETS - 10, "Bumble sent only {sent} packets");
    assert_eq!(stats.malformed, 0, "sink rejected malformed media");
    assert_eq!(stats.lost, 0, "sink reported lost media: {stats:?}");
    assert!(
        stats.received >= PACKETS - 10,
        "sink received only {} packets: {stats:?}",
        stats.received
    );
    assert!(non_silent > 0, "the sink decoded only silence: {stats:?}");
}

#[test]
#[ignore = "requires Python and a pinned Bumble install; see bt-classic-tests/scripts/install-interop-bumble.sh"]
fn our_sink_connects_to_an_encrypted_bumble_source() {
    let clock = Clock::new();
    let mut peer = Peer::spawn_encrypted(PeerOptions {
        role: PeerRole::Source,
        scenario: PeerScenario::Acceptor,
        packets: PACKETS,
        duration: StdDuration::from_secs(30),
    })
    .expect("spawn Bumble peer");
    peer.wait_ready(StdDuration::from_secs(10))
        .expect("peer should become ready");

    let mut link = connect_link(&peer, false, &clock);
    wait_initialized(&mut link, &clock, StdDuration::from_secs(10)).expect("HCI initialization");

    // Encrypt the link before the sink starts SDP and AVDTP, so media from the
    // Bumble source arrives over an encrypted link.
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

    let mut pcm = [0i16; 2048];
    let mut non_silent = 0u64;
    let deadline = StdInstant::now() + StdDuration::from_secs(20);
    while StdInstant::now() < deadline {
        let now = clock.now();
        pump_sink(&mut link, &mut sink, now).expect("pump sink");
        let read = sink.read_pcm(&mut pcm);
        non_silent += pcm[..read].iter().filter(|sample| **sample != 0).count() as u64;
        if sink.stats().received >= PACKETS || link.is_closed() {
            break;
        }
    }

    let grace = StdInstant::now() + StdDuration::from_secs(2);
    while StdInstant::now() < grace && !link.is_closed() {
        let now = clock.now();
        pump_sink(&mut link, &mut sink, now).expect("drain sink");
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
        .expect("Bumble source should succeed");
    assert!(
        outcome.bool("encrypted").expect("encrypted field"),
        "Bumble did not observe an encrypted link: {:?}",
        outcome.text("error")
    );
    assert_eq!(
        outcome
            .u32("encryption_key_size")
            .expect("encryption_key_size field"),
        16
    );
    assert_eq!(
        outcome.text("configured"),
        Some("true"),
        "Bumble did not accept our SetConfiguration: {:?}",
        outcome.text("error")
    );
    let sent = outcome.u32("packets_sent").expect("packets_sent field");
    assert!(sent >= PACKETS - 10, "Bumble sent only {sent} packets");
    assert_eq!(stats.malformed, 0, "sink rejected malformed media");
    assert_eq!(stats.lost, 0, "sink reported lost media: {stats:?}");
    assert!(
        stats.received >= PACKETS - 10,
        "sink received only {} packets: {stats:?}",
        stats.received
    );
    assert!(non_silent > 0, "the sink decoded only silence: {stats:?}");
}

#[test]
#[ignore = "requires Python and a pinned Bumble install; see bt-classic-tests/scripts/install-interop-bumble.sh"]
fn our_source_suspend_resume_and_close() {
    let clock = Clock::new();
    let mut peer = Peer::spawn(PeerOptions {
        role: PeerRole::Sink,
        scenario: PeerScenario::Lifecycle,
        packets: PACKETS,
        duration: StdDuration::from_secs(30),
    })
    .expect("spawn Bumble peer");
    peer.wait_ready(StdDuration::from_secs(10))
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

    // First streaming period.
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

    // Give the peer time to observe the Suspend command.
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
        .expect("Bumble sink should succeed");

    let events = outcome.text("events").unwrap_or_default();
    let starts = events.split(',').filter(|event| *event == "start").count();
    assert!(
        starts >= 2,
        "expected two start transitions, got `{events}`"
    );
    assert!(
        events.split(',').any(|event| event == "suspend"),
        "expected a suspend transition, got `{events}`"
    );
    assert!(
        events.split(',').any(|event| event == "close"),
        "expected a close transition, got `{events}`"
    );
    let received = outcome.u32("rtp_packets").expect("rtp_packets field");
    assert!(
        received >= PACKETS - 10,
        "Bumble received only {received} packets"
    );
}

#[test]
#[ignore = "requires Python and a pinned Bumble install; see bt-classic-tests/scripts/install-interop-bumble.sh"]
fn a_bumble_source_drives_our_sink_lifecycle() {
    let clock = Clock::new();
    let mut peer = Peer::spawn(PeerOptions {
        role: PeerRole::Source,
        scenario: PeerScenario::SourceLifecycle,
        packets: PACKETS,
        duration: StdDuration::from_secs(30),
    })
    .expect("spawn Bumble peer");
    peer.wait_ready(StdDuration::from_secs(10))
        .expect("peer should become ready");

    let mut link = connect_link(&peer, true, &clock);
    wait_initialized(&mut link, &clock, StdDuration::from_secs(10)).expect("HCI initialization");

    let mut sink = A2dpSink::new(narrow_sink_config()).expect("create sink");
    sink.listen(clock.now()).expect("listen for a stream");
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

        let streaming = events
            .iter()
            .filter(|event| matches!(event, A2dpEvent::Streaming { .. }))
            .count();
        let suspended = events
            .iter()
            .filter(|event| matches!(event, A2dpEvent::Suspended { .. }))
            .count();
        if streaming >= 2 && suspended >= 1 && sink.stats().received >= PACKETS - 10 {
            break;
        }
        if link.is_closed() {
            break;
        }
    }

    // Drain the close and any packets still in flight.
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
        .expect("Bumble source should succeed");
    assert_eq!(
        outcome.text("sdp_version"),
        Some("1.3"),
        "Bumble did not resolve our Audio Sink record through SDP"
    );
    assert_eq!(stats.malformed, 0, "sink rejected malformed media");
    assert_eq!(stats.lost, 0, "sink reported lost media: {stats:?}");
    assert!(
        stats.received >= PACKETS - 10,
        "sink received only {} packets: {stats:?}",
        stats.received
    );
    assert!(non_silent > 0, "the sink decoded only silence: {stats:?}");

    let streaming = events
        .iter()
        .filter(|event| matches!(event, A2dpEvent::Streaming { .. }))
        .count();
    let suspended = events
        .iter()
        .filter(|event| matches!(event, A2dpEvent::Suspended { .. }))
        .count();
    assert!(
        streaming >= 2,
        "sink saw {streaming} start transitions, events: {events:?}"
    );
    assert!(
        suspended >= 1,
        "sink saw {suspended} suspend transitions, events: {events:?}"
    );

    let peer_events = outcome.text("events").unwrap_or_default();
    assert!(
        peer_events.split(',').any(|event| event == "suspend"),
        "peer did not suspend: `{peer_events}`"
    );
    assert!(
        peer_events.split(',').any(|event| event == "close"),
        "peer did not close: `{peer_events}`"
    );
}

#[test]
#[ignore = "requires Python and a pinned Bumble install; see bt-classic-tests/scripts/install-interop-bumble.sh"]
fn our_source_fragments_and_reassembles_avdtp_signaling() {
    // The 48-byte MTU is the smallest AVDTP accepts. With a tiny
    // max_signal_packet our SetConfiguration is split into Start/Continue/End,
    // and the peer's oversized capability list makes its responses fragment.
    let mut config = SourceConfig::default();
    config.avdtp.signaling_mtu = 48;
    config.avdtp.max_signal_packet = 8;

    let (outcome, produced) = stream_our_source(PeerScenario::Fragmented, config);
    outcome
        .require_success()
        .expect("Bumble sink should succeed");
    assert!(
        outcome.bool("valid").expect("valid field"),
        "Bumble rejected the RTP stream: {:?}",
        outcome.text("error")
    );
    let received = outcome.u32("rtp_packets").expect("rtp_packets field");
    assert!(
        received >= PACKETS - 10,
        "Bumble received {received} of {produced} produced packets"
    );
    assert!(produced >= PACKETS - 10, "source produced only {produced}");
}

#[test]
#[ignore = "requires Python and a pinned Bumble install; see bt-classic-tests/scripts/install-interop-bumble.sh"]
fn our_source_skips_incompatible_sink_endpoints() {
    let (outcome, produced) =
        stream_our_source(PeerScenario::MultiEndpoint, SourceConfig::default());
    outcome
        .require_success()
        .expect("Bumble sink should succeed");
    assert!(
        outcome.bool("valid").expect("valid field"),
        "Bumble rejected the RTP stream: {:?}",
        outcome.text("error")
    );
    assert_eq!(
        outcome
            .u32("configured_seid")
            .expect("configured_seid field"),
        2,
        "the source did not skip the AAC endpoint"
    );
    assert_eq!(
        outcome.text("configured_codec"),
        Some("sbc"),
        "the source configured the wrong codec"
    );
    let received = outcome.u32("rtp_packets").expect("rtp_packets field");
    assert!(
        received >= PACKETS - 10,
        "Bumble received {received} of {produced} produced packets"
    );
}
