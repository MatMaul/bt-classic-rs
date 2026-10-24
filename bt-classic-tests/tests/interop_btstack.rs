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
//! ## Raw ERTM coverage
//!
//! BTstack's A2DP media channel is basic-mode L2CAP, so A2DP cannot exercise
//! ERTM against it. The peer therefore also exposes a raw ERTM service on a
//! private PSM (`--role ertm`). Our stack opens an ERTM channel to it, exchanges
//! deterministic SDUs larger than the negotiated MPS in both directions, and
//! the tests deliberately drop I-frame fragments to prove that each stack's
//! retransmission path works against the other. BTstack reports its own SDU and
//! byte counts in the result file; the Rust side validates every payload.
//!
//! ### ERTM extended-features interoperability
//!
//! BTstack decides whether a peer supports ERTM by testing bit 3 (`0x08`) of
//! the L2CAP extended-features mask (`l2cap_ertm_mode` in `l2cap.c`, and its own
//! advertised mask is `0x28`), even though the Core specification assigns ERTM
//! to bit 0 and FCS to bit 2. `bt-classic-core` therefore advertises bit 0,
//! bit 2, and bit 3, and accepts the Extended Flow Specification option that
//! bit 3 implies. This is what lets BTstack accept our mandatory-ERTM channel.
//!
//! ## Reverse-direction coverage
//!
//! The reverse direction uses BTstack's passive A2DP source (the acceptor
//! scenario): our sink discovers the BTstack Audio Source record through SDP
//! and drives AVDTP. BTstack's SDP client requires the AVDTP PSM to be encoded
//! as a 16-bit integer (`de_element_get_uint16`); `bt-classic-core` now emits
//! fixed-width 16-bit protocol parameters, so that previous
//! `SDP_SERVICE_NOT_FOUND` blocker no longer applies. The peer does not
//! currently expose a BTstack-initiated A2DP scenario, so that path is not
//! exercised here; the suite drives the acceptor path explicitly.

#![cfg(unix)]

mod support;

use std::os::unix::net::UnixStream;
use std::time::{Duration as StdDuration, Instant as StdInstant};

use bt_classic_a2dp::{
    A2dpEvent, A2dpInput, A2dpSink, A2dpSource, SinkConfig, SourceConfig, SourceState, sdp,
};
use bt_classic_core::{
    ChannelId, ChannelState, ConnHandle, Error, ErtmCounters, ErtmParams, Event as CoreEvent,
    Instant, L2capChannelParams, L2capMode, L2capModeMask, PsmPolicy, ScanEnable, StackConfig,
    Status,
};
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
    assert!(
        outcome.bool("delay_sent").expect("delay_sent field"),
        "BTstack sink did not send a delay report"
    );
    assert_eq!(
        source.last_delay(),
        1500,
        "our source did not receive BTstack's delay report"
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
    let mut delay_sent = false;
    let deadline = StdInstant::now() + StdDuration::from_secs(20);
    while StdInstant::now() < deadline {
        let now = clock.now();
        pump_sink_recording(&mut link, &mut sink, now, &mut events).expect("pump sink");
        if !delay_sent
            && events
                .iter()
                .any(|event| matches!(event, A2dpEvent::Streaming { .. }))
        {
            match sink.report_delay(now, 1500) {
                Ok(()) => delay_sent = true,
                Err(bt_classic_a2dp::Error::WouldBlock) => {}
                Err(error) => panic!("delay report failed: {error:?}"),
            }
        }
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
    assert!(delay_sent, "our sink did not send a delay report");
    assert!(
        outcome
            .bool("delay_received")
            .expect("delay_received field"),
        "BTstack source did not receive the delay report"
    );
    assert_eq!(outcome.u32("delay_100us").expect("delay_100us field"), 1500);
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

// ---------------------------------------------------------------------------
// Raw L2CAP Enhanced Retransmission Mode
// ---------------------------------------------------------------------------

/// The private PSM the BTstack peer registers for its raw ERTM service.
const ERTM_PSM: u16 = 0x1001;
/// The MPS our side advertises, small enough that test SDUs are segmented into
/// several I-frames in both directions.
const ERTM_MPS: u16 = 128;
const ERTM_TX_WINDOW: u8 = 8;
/// The number of SDUs each direction exchanges. The BTstack peer also uses this
/// value as its receive expectation, so both sides send and expect the same
/// count.
const ERTM_PACKETS: u32 = 24;

fn ertm_channel_params() -> L2capChannelParams {
    L2capChannelParams::enhanced_retransmission(
        672,
        ErtmParams {
            tx_window: ERTM_TX_WINDOW,
            max_transmit: 3,
            retransmission_timeout: 200,
            monitor_timeout: 12_000,
            mps: ERTM_MPS,
            fcs: true,
        },
    )
}

/// Rebuilds the SDUs `btstack_peer.c` sends, so the test validates the peer's
/// payloads instead of merely counting them.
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
        match link.stack.l2cap_connect_with_params(
            clock.now(),
            handle,
            ERTM_PSM,
            ertm_channel_params(),
        ) {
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

/// Spawns the BTstack raw ERTM peer, brings up the link, and opens the channel.
///
/// The returned event buffer preserves SDUs that BTstack already sent while
/// the channel was completing configuration; discarding them would lose the
/// first few peer SDUs.
fn start_ertm_peer() -> (Peer, HciLink, Clock, ChannelId, Vec<ErtmEvent>) {
    let clock = Clock::new();
    let mut peer = Peer::spawn(PeerOptions {
        role: PeerRole::Ertm,
        scenario: PeerScenario::Stream,
        packets: ERTM_PACKETS,
        duration: StdDuration::from_secs(40),
    })
    .expect("spawn BTstack peer");
    peer.wait_ready(StdDuration::from_secs(20))
        .expect("peer should become ready");

    let mut link = connect_link(&peer, false, &clock);
    wait_initialized(&mut link, &clock, StdDuration::from_secs(10)).expect("HCI initialization");
    peer.signal_rust_ready().expect("signal rust ready");

    let mut events = Vec::new();
    let (_handle, cid) =
        open_ertm_channel(&mut link, &clock, StdDuration::from_secs(10), &mut events)
            .expect("the ERTM channel should open");
    (peer, link, clock, cid, events)
}

fn assert_ertm_outcome(outcome: &support::interop::PeerOutcome) {
    outcome
        .require_success()
        .expect("BTstack ERTM peer should succeed");
    assert_eq!(outcome.text("role"), Some("ertm"));
    assert!(
        outcome.bool("valid").expect("valid field"),
        "BTstack reported an ERTM error: {:?}",
        outcome.text("error")
    );
    assert_eq!(
        outcome.u32("sdus_sent").expect("sdus_sent field"),
        ERTM_PACKETS,
        "BTstack sent the wrong number of SDUs"
    );
    assert_eq!(
        outcome.u32("sdus_received").expect("sdus_received field"),
        ERTM_PACKETS,
        "BTstack received the wrong number of SDUs"
    );
    assert_eq!(
        outcome.u32("bytes_sent").expect("bytes_sent field"),
        peer_bytes(),
        "BTstack reported the wrong number of sent bytes"
    );
    assert_eq!(
        outcome.u32("bytes_received").expect("bytes_received field"),
        rust_bytes(),
        "BTstack reported the wrong number of received bytes"
    );
    assert!(
        !outcome
            .bool("ertm_channel_open")
            .expect("ertm_channel_open field"),
        "BTstack still reports an open ERTM channel"
    );
    let events = outcome.text("events").unwrap_or_default();
    assert!(
        event_count(events, "open") >= 1,
        "BTstack did not report the ERTM channel opening: `{events}`"
    );
    assert!(
        event_count(events, "close") >= 1,
        "BTstack did not report the ERTM channel closing: `{events}`"
    );
}

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn our_ertm_channel_exchanges_data_with_a_btstack_peer() {
    let (mut peer, mut link, clock, cid, mut events) = start_ertm_peer();

    let info = link
        .stack
        .l2cap_channel(cid)
        .expect("the ERTM channel should still exist");
    assert_eq!(info.mode, L2capMode::EnhancedRetransmission);
    assert_eq!(info.local_mtu, 672);
    let remote = info.remote_ertm.expect("BTstack did not configure ERTM");
    assert!(remote.fcs, "BTstack disabled FCS");
    assert!(
        remote.mps >= ERTM_MPS,
        "BTstack advertised an MPS smaller than ours: {}",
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

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn our_ertm_channel_retransmits_to_a_btstack_peer() {
    let (mut peer, mut link, clock, cid, mut events) = start_ertm_peer();

    let info = link
        .stack
        .l2cap_channel(cid)
        .expect("the ERTM channel should still exist");
    let remote_cid = info.remote_cid.expect("the peer CID should be known");

    // Drop the first fragment of the first I-frame we send. BTstack never sees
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

#[test]
#[ignore = "requires a built BTstack peer; see bt-classic-tests/scripts/build-interop-btstack.sh"]
fn our_ertm_channel_accepts_retransmissions_from_a_btstack_peer() {
    let (mut peer, mut link, clock, cid, mut events) = start_ertm_peer();

    // Drop the next I-frame the peer sends before the stack sees it. BTstack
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
