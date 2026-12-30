//! Two-stack A2DP source/sink tests over the simulated ACL link.

mod support;

use bt_classic_a2dp::{
    A2dpEvent, A2dpSink, A2dpSource, SinkConfig, SinkState, SourceConfig, SourceState, rtp, sdp,
};
use bt_classic_core::{
    AttributeRange, ChannelDirection, Event, HostConfig, L2capMode, sdp_services,
};
use bt_classic_sbc::{BitpoolPolicy, Capabilities, Encoder, MAX_FRAME_LEN, Preferences};
use bt_classic_tests::support::{
    a2dp::{PSM, apply_action, input, narrow_sbc_config, narrow_sink_config, policy},
    pcm as shared_pcm,
    pending::PendingL2cap,
    record::drain_core,
};
use bt_core::{Duration, Role, Status};
use support::stack::Pair;

struct Harness {
    pair: Pair,
    source: A2dpSource<'static>,
    sink: A2dpSink<'static>,
    source_events: Vec<A2dpEvent>,
    sink_events: Vec<A2dpEvent>,
    pending_a: PendingL2cap,
    pending_b: PendingL2cap,
}

impl Harness {
    fn new() -> Self {
        Self::with_configs(SourceConfig::default(), SinkConfig::default())
    }

    fn with_configs(source_config: SourceConfig, sink_config: SinkConfig) -> Self {
        Self::with_acl_mtu(1024, source_config, sink_config)
    }

    fn with_acl_mtu(acl_mtu: u16, source_config: SourceConfig, sink_config: SinkConfig) -> Self {
        let mut config_a = HostConfig::default();
        config_a.sdp.services = sdp_services![sdp::AUDIO_SOURCE_SERVICE, sdp::AUDIO_SINK_SERVICE];
        let mut config_b = HostConfig::default();
        config_b.sdp.services = sdp_services![sdp::AUDIO_SOURCE_SERVICE, sdp::AUDIO_SINK_SERVICE];

        let mut pair = Pair::with_configs(acl_mtu, config_a, config_b);
        pair.a
            .register_psm(bt_classic_core::Psm::new(PSM).unwrap(), policy())
            .unwrap();
        pair.b
            .register_psm(bt_classic_core::Psm::new(PSM).unwrap(), policy())
            .unwrap();
        pair.pump();

        let source = A2dpSource::new(
            source_config,
            shared_pcm::pcm_ring_i16(bt_classic_a2dp::source::DEFAULT_PCM_SAMPLES),
        )
        .unwrap();
        let sink = A2dpSink::new(
            sink_config,
            shared_pcm::pcm_ring_i16(bt_classic_a2dp::sink::DEFAULT_PCM_SAMPLES),
        )
        .unwrap();
        let handle = pair.handle;
        let now = pair.now;
        let mut harness = Self {
            pair,
            source,
            sink,
            source_events: Vec::new(),
            sink_events: Vec::new(),
            pending_a: PendingL2cap::default(),
            pending_b: PendingL2cap::default(),
        };
        let addr_a = support::stack::PEER_A;
        let addr_b = support::stack::PEER_B;
        harness
            .source
            .handle_core_event(
                now,
                &Event::Connected {
                    handle,
                    addr: addr_b,
                    role: Role::Central,
                    encryption: Default::default(),
                },
            )
            .unwrap();
        harness
            .sink
            .handle_core_event(
                now,
                &Event::Connected {
                    handle,
                    addr: addr_a,
                    role: Role::Peripheral,
                    encryption: Default::default(),
                },
            )
            .unwrap();
        harness.source_events.clear();
        harness.sink_events.clear();
        harness
    }

    fn forward(&mut self) {
        for event in drain_core(&mut self.pair.a) {
            if let Some(input) = input(&event)
                && self
                    .source
                    .handle_core_event(self.pair.now, &input)
                    .is_err()
            {
                // Errors are reported through the event queue.
            }
        }
        for event in drain_core(&mut self.pair.b) {
            if let Some(input) = input(&event)
                && self.sink.handle_core_event(self.pair.now, &input).is_err()
            {}
        }
    }

    fn apply_actions(&mut self) {
        let now = self.pair.now;
        self.pending_a
            .retry(&mut self.pair.a, now)
            .expect("retry source actions");
        self.pending_b
            .retry(&mut self.pair.b, now)
            .expect("retry sink actions");

        while let Some(action) = self.source.poll_action() {
            let now = self.pair.now;
            apply_action(&mut self.pair.a, now, action, &mut self.pending_a)
                .expect("apply source action");
        }
        while let Some(action) = self.sink.poll_action() {
            let now = self.pair.now;
            apply_action(&mut self.pair.b, now, action, &mut self.pending_b)
                .expect("apply sink action");
        }
    }

    fn collect_events(&mut self) {
        while let Some(event) = self.source.poll_event() {
            self.source_events.push(event);
        }
        while let Some(event) = self.sink.poll_event() {
            self.sink_events.push(event);
        }
    }

    /// Sends an already-framed RTP packet from the source's media channel and
    /// delivers it to the sink through the simulated L2CAP transport.
    fn send_media(&mut self, packet: &[u8]) {
        let cid = self
            .source
            .media_cid()
            .expect("streaming source media channel");
        self.pair
            .a
            .l2cap_send(cid, packet)
            .expect("media packet fits the channel MTU");
        self.pair.pump();
        self.forward();
        self.collect_events();
    }

    fn drive(&mut self) {
        let mut idle = 0;
        for _ in 0..512 {
            let mut progressed = false;
            let before_a = self.source_events.len();
            let before_b = self.sink_events.len();
            self.forward();
            self.apply_actions();
            self.pair.pump();
            self.collect_events();
            progressed |= self.source_events.len() != before_a;
            progressed |= self.sink_events.len() != before_b;
            progressed |= !self.pending_a.is_empty();
            progressed |= !self.pending_b.is_empty();
            if progressed {
                idle = 0;
            } else {
                idle += 1;
                if idle >= 3 {
                    return;
                }
            }
        }
        panic!("A2DP simulation did not settle");
    }

    fn setup(&mut self) {
        self.setup_with(false);
    }

    /// Starts a session where the sink initiates discovery and stream setup and
    /// the source accepts inbound AVDTP commands.
    fn setup_sink_initiated(&mut self) {
        self.setup_with(true);
    }

    fn setup_with(&mut self, sink_initiates: bool) {
        if sink_initiates {
            self.sink
                .connect(self.pair.now, support::stack::PEER_A)
                .unwrap();
        } else {
            self.sink.listen(self.pair.now).unwrap();
            self.source
                .connect(self.pair.now, support::stack::PEER_B)
                .unwrap();
        }
        self.wait_for_streaming();
    }

    fn wait_for_streaming(&mut self) {
        for _ in 0..64 {
            self.drive();
            if self.source.state() == bt_classic_a2dp::SourceState::Streaming
                && self.sink.state() == bt_classic_a2dp::SinkState::Streaming
            {
                return;
            }
            self.pair.now = self.pair.now.wrapping_add(Duration::from_millis(5));
        }
        panic!(
            "stream did not start: source={:?} sink={:?} source events {:?} sink events {:?}",
            self.source.state(),
            self.sink.state(),
            self.source_events,
            self.sink_events
        );
    }
}

fn stereo_sine(frames: usize) -> Vec<i16> {
    let mut samples = Vec::with_capacity(frames * 2);
    for index in 0..frames {
        let phase = (index % 64) as f64 / 64.0 * core::f64::consts::TAU;
        let left = (phase.sin() * 8000.0) as i16;
        let right = ((phase * 2.0).sin() * 6000.0) as i16;
        samples.push(left);
        samples.push(right);
    }
    samples
}

fn snr(reference: &[i16], decoded: &[i16]) -> f64 {
    let mut signal = 0.0;
    let mut noise = 0.0;
    for (&expected, &actual) in reference.iter().zip(decoded) {
        let expected = f64::from(expected);
        let actual = f64::from(actual);
        signal += expected * expected;
        noise += (expected - actual) * (expected - actual);
    }
    if noise <= f64::EPSILON {
        return f64::INFINITY;
    }
    10.0 * (signal / noise).log10()
}

/// Encodes one silent SBC frame with the configuration negotiated by the
/// running harness, so hand-built media packets decode on the peer.
fn sbc_frame(harness: &Harness) -> Vec<u8> {
    let config = harness.sink.codec().expect("stream is configured").sbc;
    let mut encoder = Encoder::new(config).unwrap();
    let pcm = vec![0i16; config.pcm_samples()];
    let mut frame = [0u8; MAX_FRAME_LEN];
    let len = encoder.encode(&pcm, &mut frame).unwrap();
    frame[..len].to_vec()
}

/// Builds an RTP packet carrying `frame_count` copies of `frame`.
fn media_packet(
    sequence: u16,
    timestamp: u32,
    ssrc: u32,
    payload_type: u8,
    frame: &[u8],
    frame_count: u8,
) -> Vec<u8> {
    let header = rtp::Header {
        marker: false,
        payload_type,
        sequence,
        timestamp,
        ssrc,
    };
    let mut packet = vec![0u8; rtp::HEADER_LEN];
    header.encode(&mut packet).unwrap();
    packet.push(frame_count);
    for _ in 0..frame_count {
        packet.extend_from_slice(frame);
    }
    packet
}

#[test]
fn media_transport_defaults_to_basic_mode() {
    let mut harness = Harness::new();
    harness.setup();

    let modes: Vec<_> = harness
        .pair
        .a
        .l2cap_channels()
        .filter(|channel| channel.psm == PSM)
        .map(|channel| channel.mode)
        .collect();
    assert_eq!(modes.len(), 2, "expected signaling and media channels");
    assert!(
        modes.iter().all(|mode| *mode == L2capMode::Basic),
        "media transport should default to Basic mode, got {modes:?}"
    );
}

fn ertm_session() -> bt_classic_a2dp::avdtp::SessionConfig {
    bt_classic_a2dp::avdtp::SessionConfig {
        media_mode: L2capMode::EnhancedRetransmission,
        ..bt_classic_a2dp::avdtp::SessionConfig::default()
    }
}

fn ertm_configs() -> (SourceConfig, SinkConfig) {
    let avdtp = ertm_session();
    (
        SourceConfig {
            avdtp,
            ..SourceConfig::default()
        },
        SinkConfig {
            avdtp,
            ..SinkConfig::default()
        },
    )
}

fn narrow_configs() -> (SourceConfig, SinkConfig) {
    let config = narrow_sbc_config();
    let capabilities = Capabilities::from_config(config);
    let preferences = Preferences {
        frequency: config.frequency,
        channel_mode: config.channel_mode,
        blocks: config.blocks,
        subbands: config.subbands,
        allocation: config.allocation,
        bitpool: BitpoolPolicy::Fixed(config.bitpool),
    };
    (
        SourceConfig {
            local_capabilities: capabilities,
            preferences,
            ..SourceConfig::default()
        },
        narrow_sink_config(),
    )
}

#[test]
fn media_transport_can_use_ertm() {
    let (source_config, sink_config) = ertm_configs();
    let mut harness = Harness::with_configs(source_config, sink_config);
    harness.setup();

    assert!(
        harness
            .pair
            .a
            .l2cap_channels()
            .any(|channel| channel.psm == PSM && channel.mode == L2capMode::EnhancedRetransmission),
        "the media transport should use ERTM when configured"
    );
}

#[test]
fn media_streams_over_ertm() {
    let (source_config, sink_config) = ertm_configs();
    let mut harness = Harness::with_configs(source_config, sink_config);
    harness.setup();

    assert!(
        harness
            .pair
            .a
            .l2cap_channels()
            .any(|channel| channel.psm == PSM && channel.mode == L2capMode::EnhancedRetransmission),
        "the media transport should use ERTM when configured"
    );
    assert!(
        harness
            .source_events
            .iter()
            .any(|event| matches!(event, A2dpEvent::Streaming { .. }))
    );
    assert!(
        harness
            .sink_events
            .iter()
            .any(|event| matches!(event, A2dpEvent::Streaming { .. }))
    );

    stream_pcm_and_validate(&mut harness);
}

#[test]
fn source_uses_narrowband_frame_timing() {
    let (source_config, sink_config) = narrow_configs();
    let mut harness = Harness::with_configs(source_config, sink_config);
    harness.setup();

    let expected = narrow_sbc_config();
    assert_eq!(harness.source.codec().unwrap().sbc, expected);
    assert_eq!(harness.sink.codec().unwrap().sbc, expected);

    let input = stereo_sine(16_384);
    let mut cursor = 0;
    let mut previous: Option<(u32, u8)> = None;
    let mut packets = 0u32;

    for _ in 0..40 {
        harness.pair.now = harness.pair.now.wrapping_add(Duration::from_millis(2));
        harness.source.handle_timeout(harness.pair.now);
        harness.sink.handle_timeout(harness.pair.now);
        harness.forward();

        // Roughly 2 ms of 44.1 kHz stereo audio per step.
        let end = (cursor + 176).min(input.len());
        cursor += harness.source.write_pcm(&input[cursor..end]).unwrap();

        if let Some(media) = harness.source.poll_media() {
            let packet = rtp::Packet::parse(media.data).expect("media packet parses");
            let payload = rtp::MediaPayload::parse(packet.payload).expect("media payload parses");
            if let Some((last_timestamp, last_frames)) = previous {
                let step = packet.header.timestamp.wrapping_sub(last_timestamp);
                assert_eq!(
                    step,
                    u32::from(last_frames) * expected.pcm_frames() as u32,
                    "16x4 packets must advance by 64 samples per frame"
                );
            }
            previous = Some((packet.header.timestamp, payload.frame_count));
            packets += 1;
        }

        harness.apply_actions();
        harness.pair.pump();
        harness.forward();
        harness.collect_events();
    }

    assert!(packets >= 2, "only produced {packets} RTP packets");
}

#[test]
fn source_reports_pcm_underrun() {
    let mut harness = Harness::new();
    harness.setup();

    harness.pair.now = harness.pair.now.wrapping_add(Duration::from_millis(50));
    harness.source.handle_timeout(harness.pair.now);
    assert!(harness.source.poll_media().is_none());
    harness.collect_events();

    let codec = harness.source.codec().unwrap();
    let frames = harness
        .source_events
        .iter()
        .find_map(|event| match event {
            A2dpEvent::PcmUnderrun { frames, .. } => Some(*frames),
            _ => None,
        })
        .unwrap_or_else(|| {
            panic!(
                "source did not report an underrun: {:?}",
                harness.source_events
            )
        });
    assert!(
        frames >= codec.sbc.pcm_frames() && frames % codec.sbc.pcm_frames() == 0,
        "underrun must report missing PCM frames, not packet frames: {frames}"
    );
}

#[test]
fn sink_reports_pcm_underrun() {
    let mut harness = Harness::new();
    harness.setup();

    let mut pcm = [0i16; 16];
    assert_eq!(harness.sink.read_pcm(&mut pcm), 0);
    harness.collect_events();

    assert!(
        harness
            .sink_events
            .iter()
            .any(|event| matches!(event, A2dpEvent::PcmUnderrun { .. })),
        "sink did not report an underrun: {:?}",
        harness.sink_events
    );
}

#[test]
fn source_streams_to_sink_over_simulated_link() {
    let mut harness = Harness::new();
    harness.setup();
    assert!(
        harness
            .source_events
            .iter()
            .any(|event| matches!(event, A2dpEvent::Configured { .. }))
    );
    assert!(
        harness
            .source_events
            .iter()
            .any(|event| matches!(event, A2dpEvent::Streaming { .. }))
    );
    assert!(
        harness
            .sink_events
            .iter()
            .any(|event| matches!(event, A2dpEvent::Streaming { .. }))
    );

    stream_pcm_and_validate(&mut harness);
}

#[test]
fn source_streams_over_small_acl_fragments() {
    let mut harness = Harness::with_acl_mtu(48, SourceConfig::default(), SinkConfig::default());
    harness.setup();

    stream_pcm_and_validate(&mut harness);

    assert!(
        harness.pair.max_outgoing_a > 0,
        "the source sent no ACL data"
    );
    assert!(
        harness.pair.max_outgoing_a <= 48,
        "the source ignored the controller ACL MTU: {}",
        harness.pair.max_outgoing_a
    );
}

/// Streams PCM through the harness and validates that the sink decoded it.
fn stream_pcm_and_validate(harness: &mut Harness) {
    let input = stereo_sine(44_100);
    let mut cursor = 0;
    let mut decoded = Vec::new();
    let mut packets = 0usize;

    for _ in 0..40 {
        harness.pair.now = harness.pair.now.wrapping_add(Duration::from_millis(24));
        harness.source.handle_timeout(harness.pair.now);
        harness.sink.handle_timeout(harness.pair.now);
        harness.forward();

        let end = (cursor + 2048).min(input.len());
        let written = harness.source.write_pcm(&input[cursor..end]).unwrap();
        cursor += written;
        assert!(written > 0);

        let packet = harness
            .source
            .poll_media()
            .map(|media| (media.cid, media.data.to_vec()));
        if let Some((cid, data)) = packet {
            if packets == 0 {
                let parsed = rtp::Packet::parse(&data).expect("first media packet parses");
                assert!(
                    !parsed.header.marker,
                    "A2DP SBC requires the marker bit to be zero"
                );
                assert_eq!(parsed.header.payload_type, rtp::DEFAULT_PAYLOAD_TYPE);
                assert_eq!(parsed.header.timestamp, 0);
                assert_eq!(parsed.header.sequence, 0);
                let media = rtp::MediaPayload::parse(parsed.payload).unwrap();
                assert!(media.frame_count > 0);
            }
            harness.pair.a.l2cap_send(cid, &data).unwrap();
            packets += 1;
        }

        harness.apply_actions();
        harness.pair.pump();
        harness.forward();
        harness.collect_events();

        let mut buffer = vec![0i16; 4096];
        let read = harness.sink.read_pcm(&mut buffer);
        decoded.extend_from_slice(&buffer[..read]);
    }

    assert!(packets > 0, "the source produced no RTP packets");
    assert!(
        decoded.len() > 1000,
        "the sink decoded only {} samples",
        decoded.len()
    );
    assert!(
        harness.sink.stats().received > 0,
        "the sink accepted no RTP packets"
    );
    assert!(
        decoded.iter().any(|sample| *sample != 0),
        "decoded PCM is silent"
    );

    // SBC is lossy and the analysis/synthesis filters introduce a group delay.
    // Find the alignment with the best SNR, then require a modest match.
    let compare = 4000.min(decoded.len() / 2).min(input.len() / 2);
    let mut best = f64::NEG_INFINITY;
    for offset in 0..1024 {
        if offset + compare > input.len() {
            break;
        }
        best = best.max(snr(&input[offset..offset + compare], &decoded[..compare]));
    }
    assert!(
        best > 10.0,
        "decoded PCM SNR is only {best:.1} dB; expected an SBC-tolerant match"
    );
}

#[test]
fn inbound_sdp_query_during_discovery_does_not_corrupt_source() {
    let mut harness = Harness::new();
    let handle = harness.pair.handle;
    let now = harness.pair.now;

    // Start discovery but leave its SDP connect action pending, so the source
    // is still in the Connecting phase when the peer queries our server.
    harness.source.connect(now, support::stack::PEER_B).unwrap();
    harness.forward();

    harness.pair.b.sdp_connect(now, handle).unwrap();
    harness.pair.pump();
    assert!(
        harness.pair.a.l2cap_channels().any(|channel| {
            channel.psm == bt_classic_core::sdp::SDP_PSM
                && channel.direction == ChannelDirection::Inbound
        }),
        "the peer's SDP channel should be open on stack A"
    );
    harness.forward();

    harness
        .pair
        .b
        .sdp_search_attributes(
            handle,
            &[bt_core::well_known::A2DP_SOURCE],
            &[AttributeRange::single(
                bt_classic_core::sdp::SERVICE_CLASS_ID_LIST,
            )],
            512,
        )
        .unwrap();
    harness.pair.pump();
    harness.pair.b.sdp_disconnect(handle).unwrap();
    harness.pair.pump();
    harness.forward();
    harness.collect_events();

    assert_eq!(
        harness.source.state(),
        bt_classic_a2dp::SourceState::Discovering
    );
    assert!(
        !harness
            .source_events
            .iter()
            .any(|event| matches!(event, A2dpEvent::Error(bt_classic_a2dp::Error::NotFound))),
        "an inbound SDP channel must not abort discovery: {:?}",
        harness.source_events
    );

    // Discovery then runs normally; the source opens its own outbound channel.
    harness.sink.listen(now).unwrap();
    harness.apply_actions();
    harness.pair.pump();
    assert!(
        harness.pair.a.l2cap_channels().any(|channel| {
            channel.psm == bt_classic_core::sdp::SDP_PSM
                && channel.direction == ChannelDirection::Outbound
        }),
        "the source should open its own outbound SDP channel"
    );

    harness.wait_for_streaming();
    assert_eq!(
        harness.source.state(),
        bt_classic_a2dp::SourceState::Streaming
    );
    assert_eq!(harness.sink.state(), bt_classic_a2dp::SinkState::Streaming);
}

#[test]
fn sink_initiates_stream_to_source_over_simulated_link() {
    let mut harness = Harness::new();
    harness.setup_sink_initiated();

    assert_eq!(
        harness.source.state(),
        bt_classic_a2dp::SourceState::Streaming
    );
    assert_eq!(harness.sink.state(), bt_classic_a2dp::SinkState::Streaming);
    assert!(
        harness
            .sink_events
            .iter()
            .any(|event| matches!(event, A2dpEvent::Configured { .. }))
    );
    assert!(
        harness
            .sink_events
            .iter()
            .any(|event| matches!(event, A2dpEvent::Streaming { .. }))
    );
    assert!(
        harness
            .source_events
            .iter()
            .any(|event| matches!(event, A2dpEvent::Streaming { .. }))
    );

    let input = stereo_sine(44_100);
    let mut cursor = 0;
    let mut decoded = Vec::new();
    let mut packets = 0usize;

    for _ in 0..20 {
        harness.pair.now = harness.pair.now.wrapping_add(Duration::from_millis(24));
        harness.source.handle_timeout(harness.pair.now);
        harness.sink.handle_timeout(harness.pair.now);
        harness.forward();

        let end = (cursor + 2048).min(input.len());
        let written = harness.source.write_pcm(&input[cursor..end]).unwrap();
        cursor += written;
        assert!(written > 0);

        let packet = harness
            .source
            .poll_media()
            .map(|media| (media.cid, media.data.to_vec()));
        if let Some((cid, data)) = packet {
            harness.pair.a.l2cap_send(cid, &data).unwrap();
            packets += 1;
        }

        harness.apply_actions();
        harness.pair.pump();
        harness.forward();
        harness.collect_events();

        let mut buffer = vec![0i16; 4096];
        let read = harness.sink.read_pcm(&mut buffer);
        decoded.extend_from_slice(&buffer[..read]);
    }

    assert!(packets > 0, "the source produced no RTP packets");
    assert!(
        harness.sink.stats().received > 0,
        "the sink accepted no RTP packets"
    );
    assert!(
        decoded.iter().any(|sample| *sample != 0),
        "decoded PCM is silent"
    );
}

#[test]
fn suspend_resume_and_close() {
    let mut harness = Harness::new();
    harness.setup();

    harness.source.suspend(harness.pair.now).unwrap();
    harness.drive();
    assert_eq!(
        harness.source.state(),
        bt_classic_a2dp::SourceState::Suspended
    );
    assert_eq!(harness.sink.state(), bt_classic_a2dp::SinkState::Suspended);
    assert!(
        harness
            .sink_events
            .iter()
            .any(|event| matches!(event, A2dpEvent::Suspended { .. }))
    );

    harness.source.resume(harness.pair.now).unwrap();
    harness.drive();
    assert_eq!(
        harness.source.state(),
        bt_classic_a2dp::SourceState::Streaming
    );
    assert_eq!(harness.sink.state(), bt_classic_a2dp::SinkState::Streaming);

    harness.source.close(harness.pair.now).unwrap();
    harness.drive();
    assert_eq!(harness.source.state(), bt_classic_a2dp::SourceState::Idle);
    assert_eq!(harness.sink.state(), bt_classic_a2dp::SinkState::Listening);
    assert!(harness.source.session().stream().is_none());
    assert!(harness.sink.session().stream().is_none());
}

fn assert_no_errors(harness: &Harness) {
    for events in [&harness.source_events, &harness.sink_events] {
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, A2dpEvent::Error(_))),
            "{events:?}"
        );
    }
}

#[test]
fn source_can_start_the_stream_that_the_sink_opened() {
    let mut harness = Harness::new();
    harness
        .sink
        .connect(harness.pair.now, support::stack::PEER_A)
        .unwrap();
    for _ in 0..64 {
        harness.forward();
        // The sink starts the stream in the same round.
        if harness.source.state() == SourceState::Open {
            harness.source.start(harness.pair.now).unwrap();
        }
        harness.apply_actions();
        harness.pair.pump();
        harness.collect_events();
    }
    assert_eq!(
        (harness.source.state(), harness.sink.state()),
        (SourceState::Streaming, SinkState::Streaming)
    );
    assert_no_errors(&harness);
}

#[test]
fn both_sides_can_suspend_and_start_at_the_same_time() {
    // A side that still waits for another answer holds its command back and
    // tries again later. The peer's command has arrived by then.
    for (source_waits, sink_waits) in [(false, false), (true, false), (false, true)] {
        let mut harness = Harness::new();
        harness.setup();
        for suspend in [true, false] {
            let now = harness.pair.now;
            if source_waits {
                harness.source.get_configuration(now).unwrap();
            }
            if sink_waits {
                harness.sink.get_configuration(now).unwrap();
            }
            let expected = if suspend {
                harness.source.suspend(now).unwrap();
                harness.sink.suspend(now).unwrap();
                (SourceState::Suspended, SinkState::Suspended)
            } else {
                harness.source.start(now).unwrap();
                harness.sink.start(now).unwrap();
                (SourceState::Streaming, SinkState::Streaming)
            };
            harness.drive();
            harness.pair.now = harness.pair.now.wrapping_add(Duration::from_millis(100));
            harness.source.handle_timeout(harness.pair.now);
            harness.sink.handle_timeout(harness.pair.now);
            harness.drive();
            assert_eq!(
                (harness.source.state(), harness.sink.state()),
                expected,
                "source waits: {source_waits}, sink waits: {sink_waits}"
            );
        }
        assert_no_errors(&harness);
    }
}

#[test]
fn disconnect_during_streaming_is_clean() {
    let mut harness = Harness::new();
    harness.setup();

    let channel = harness
        .source
        .media_cid()
        .expect("streaming source has a media channel");
    let handle = harness.pair.handle;
    let now = harness.pair.now;
    harness.pair.ca.disconnection_complete(
        &mut harness.pair.a,
        now,
        Status::SUCCESS,
        handle,
        Status::REMOTE_USER_TERMINATED_CONNECTION,
    );
    harness.pair.cb.disconnection_complete(
        &mut harness.pair.b,
        now,
        Status::SUCCESS,
        handle,
        Status::REMOTE_USER_TERMINATED_CONNECTION,
    );
    harness.pair.pump();
    harness.forward();
    harness.collect_events();

    assert_eq!(harness.source.state(), bt_classic_a2dp::SourceState::Idle);
    assert_eq!(
        harness.sink.state(),
        bt_classic_a2dp::SinkState::WaitingForLink
    );
    assert!(
        harness
            .source_events
            .iter()
            .any(|event| matches!(event, A2dpEvent::Disconnected { .. }))
    );
    assert!(
        harness
            .sink_events
            .iter()
            .any(|event| matches!(event, A2dpEvent::Disconnected { .. }))
    );
    let _ = channel;
}

#[test]
fn source_can_disable_delay_reporting() {
    let mut harness = Harness::with_configs(
        SourceConfig {
            delay_reporting: false,
            ..SourceConfig::default()
        },
        SinkConfig::default(),
    );
    harness.setup();

    let capabilities = harness.source.session().local_seps()[0].capabilities();
    assert!(
        !capabilities.windows(2).any(|window| window == [0x08, 0x00]),
        "source must not advertise Delay Reporting: {capabilities:?}"
    );
    assert!(
        harness
            .source_events
            .iter()
            .all(|event| !matches!(event, A2dpEvent::DelayReported { .. }))
    );
    let now = harness.pair.now;
    assert_eq!(
        harness.sink.report_delay(now, 100),
        Err(bt_classic_a2dp::Error::DelayNotNegotiated)
    );
}

#[test]
fn sink_reports_delay_to_the_source() {
    let mut harness = Harness::new();
    harness.setup();

    let now = harness.pair.now;
    harness.sink.report_delay(now, 150).unwrap();
    harness.drive();

    assert_eq!(harness.source.last_delay(), 150);
    assert!(
        harness
            .source_events
            .iter()
            .any(|event| matches!(event, A2dpEvent::DelayReported { delay: 150, .. }))
    );
    assert!(
        harness
            .sink_events
            .iter()
            .any(|event| matches!(event, A2dpEvent::DelayReportAccepted { delay: 150, .. }))
    );
}

#[test]
fn sink_sends_the_initial_delay_report_after_configuration() {
    let mut harness = Harness::new();
    harness.setup();

    assert!(
        harness
            .source_events
            .iter()
            .any(|event| matches!(event, A2dpEvent::DelayReported { delay: 0, .. })),
        "initial delay report missing: {:?}",
        harness.source_events
    );
    assert!(
        harness
            .sink_events
            .iter()
            .any(|event| matches!(event, A2dpEvent::DelayReportAccepted { delay: 0, .. })),
        "initial delay report confirmation missing: {:?}",
        harness.sink_events
    );
}

#[test]
fn sink_reports_delay_changes_without_periodic_resends() {
    let mut harness = Harness::new();
    harness.setup();
    let report_count = |events: &[A2dpEvent]| {
        events
            .iter()
            .filter(|event| matches!(event, A2dpEvent::DelayReported { .. }))
            .count()
    };
    let initial = report_count(&harness.source_events);

    let now = harness.pair.now;
    harness.sink.queue_delay_report(now, 80);
    harness.sink.handle_timeout(now);
    harness.drive();
    assert_eq!(harness.source.last_delay(), 80);
    let after_change = report_count(&harness.source_events);
    assert_eq!(after_change, initial + 1);

    // Supplying the same value does not send another report.
    harness.sink.queue_delay_report(now, 80);
    harness.sink.handle_timeout(now);
    harness.drive();
    assert_eq!(report_count(&harness.source_events), after_change);

    // Time passing alone does not resend a report.
    for _ in 0..3 {
        harness.pair.now = harness.pair.now.wrapping_add(Duration::from_secs(1));
        let now = harness.pair.now;
        harness.sink.handle_timeout(now);
        harness.source.handle_timeout(now);
        harness.drive();
    }
    assert_eq!(report_count(&harness.source_events), after_change);

    let now = harness.pair.now;
    harness.sink.queue_delay_report(now, 120);
    harness.sink.handle_timeout(now);
    harness.drive();
    assert_eq!(harness.source.last_delay(), 120);
    assert_eq!(report_count(&harness.source_events), after_change + 1);
}

#[test]
fn sink_queues_delay_report_before_configuration() {
    let mut harness = Harness::new();
    let now = harness.pair.now;
    harness.sink.listen(now).unwrap();
    harness.sink.queue_delay_report(now, 123);
    harness.source.connect(now, support::stack::PEER_B).unwrap();
    harness.wait_for_streaming();

    assert_eq!(harness.source.last_delay(), 123);
    assert!(
        harness
            .source_events
            .iter()
            .any(|event| matches!(event, A2dpEvent::DelayReported { delay: 123, .. }))
    );
}

#[test]
fn sink_initiated_setup_reports_delay_before_streaming() {
    let mut harness = Harness::new();
    harness.setup_sink_initiated();

    let configured = harness
        .source_events
        .iter()
        .position(|event| matches!(event, A2dpEvent::Configured { .. }))
        .expect("source configured event");
    let reported = harness
        .source_events
        .iter()
        .position(|event| matches!(event, A2dpEvent::DelayReported { .. }))
        .expect("source delay report event");
    let streaming = harness
        .source_events
        .iter()
        .position(|event| matches!(event, A2dpEvent::Streaming { .. }))
        .expect("source streaming event");
    assert!(
        configured < reported,
        "delay report must follow configuration: {:?}",
        harness.source_events
    );
    assert!(
        reported < streaming,
        "initial delay report must precede streaming: {:?}",
        harness.source_events
    );
}

#[test]
fn source_stamps_configured_rtp_identifiers() {
    let source_config = SourceConfig {
        payload_type: 0x60,
        ssrc: 0x0bad_1234,
        initial_sequence: 0x1234,
        initial_timestamp: 0x0100_0000,
        frames_per_packet: 3,
        ..SourceConfig::default()
    };
    let sink_config = SinkConfig {
        payload_type: 0x60,
        ..SinkConfig::default()
    };
    let mut harness = Harness::with_configs(source_config, sink_config);
    harness.setup();

    assert_eq!(harness.source.sequence(), 0x1234);
    assert_eq!(harness.source.timestamp(), 0x0100_0000);

    let codec = harness.source.codec().unwrap().sbc;
    harness.pair.now = harness.pair.now.wrapping_add(Duration::from_millis(10));
    harness.source.handle_timeout(harness.pair.now);
    let input = stereo_sine(codec.pcm_samples() * 2);
    harness.source.write_pcm(&input).unwrap();

    let (frame_count, header) = {
        let media = harness.source.poll_media().expect("first RTP packet");
        let packet = rtp::Packet::parse(media.data).expect("RTP packet parses");
        let payload = rtp::MediaPayload::parse(packet.payload).expect("media payload parses");
        (payload.frame_count, packet.header)
    };

    assert_eq!(header.payload_type, 0x60);
    assert_eq!(header.ssrc, 0x0bad_1234);
    assert_eq!(header.sequence, 0x1234);
    assert_eq!(header.timestamp, 0x0100_0000);
    assert!(
        !header.marker,
        "A2DP SBC requires the marker bit to be zero"
    );
    assert_eq!(frame_count, 3);
    assert_eq!(harness.source.sequence(), 0x1235);
    assert_eq!(
        harness.source.timestamp(),
        0x0100_0000 + 3 * codec.pcm_frames() as u32
    );
}

#[test]
fn source_packet_limit_caps_frames_per_packet() {
    let source_config = SourceConfig {
        frames_per_packet: 8,
        max_media_packet: 300,
        ..SourceConfig::default()
    };
    let mut harness = Harness::with_configs(source_config, SinkConfig::default());
    harness.setup();

    let codec = harness.source.codec().unwrap().sbc;
    let max_frames = (300 - rtp::HEADER_LEN - 1) / codec.frame_len();
    assert!(
        max_frames < 8,
        "the packet limit must bind before frames_per_packet"
    );

    harness.pair.now = harness.pair.now.wrapping_add(Duration::from_millis(10));
    harness.source.handle_timeout(harness.pair.now);
    let input = stereo_sine(codec.pcm_samples() * 4);
    harness.source.write_pcm(&input).unwrap();

    let media = harness.source.poll_media().expect("first RTP packet");
    assert!(media.data.len() <= 300, "packet exceeds max_media_packet");
    let packet = rtp::Packet::parse(media.data).expect("RTP packet parses");
    let payload = rtp::MediaPayload::parse(packet.payload).expect("media payload parses");
    assert_eq!(payload.frame_count as usize, max_frames);
}

#[test]
fn source_packet_sizing_respects_the_peer_media_mtu() {
    let sink_config = SinkConfig {
        avdtp: bt_classic_a2dp::avdtp::SessionConfig {
            media_mtu: bt_classic_a2dp::MIN_L2CAP_MTU,
            ..bt_classic_a2dp::avdtp::SessionConfig::default()
        },
        ..SinkConfig::default()
    };
    let mut harness = Harness::with_configs(SourceConfig::default(), sink_config);
    harness.setup();

    let codec = harness.source.codec().unwrap().sbc;
    let expected_frames = ((usize::from(bt_classic_a2dp::MIN_L2CAP_MTU) - rtp::HEADER_LEN - 1)
        / codec.frame_len())
    .clamp(1, rtp::MAX_FRAMES);
    assert!(
        expected_frames < 8,
        "the peer MTU must bind before the default frame cap"
    );

    harness.pair.now = harness.pair.now.wrapping_add(Duration::from_millis(10));
    harness.source.handle_timeout(harness.pair.now);
    let input = stereo_sine(codec.pcm_samples() * 8);
    harness.source.write_pcm(&input).unwrap();

    let media = harness.source.poll_media().expect("first RTP packet");
    assert!(
        media.data.len() <= usize::from(bt_classic_a2dp::MIN_L2CAP_MTU),
        "packet exceeds the peer media MTU"
    );
    let packet = rtp::Packet::parse(media.data).expect("RTP packet parses");
    let payload = rtp::MediaPayload::parse(packet.payload).expect("media payload parses");
    assert_eq!(payload.frame_count as usize, expected_frames);
}

#[test]
fn source_reports_pcm_overrun() {
    let mut harness = Harness::new();
    harness.setup();

    let overflow = vec![0i16; bt_classic_a2dp::source::DEFAULT_PCM_SAMPLES + 808];
    let written = harness.source.write_pcm(&overflow).unwrap();
    assert_eq!(
        written,
        bt_classic_a2dp::source::DEFAULT_PCM_SAMPLES,
        "the PCM ring accepts exactly its capacity"
    );
    harness.collect_events();

    assert!(
        harness
            .source_events
            .iter()
            .any(|event| matches!(event, A2dpEvent::PcmOverrun { frames: 404, .. })),
        "source did not report the dropped PCM: {:?}",
        harness.source_events
    );
}

#[test]
fn sink_reports_pcm_overrun() {
    let mut harness = Harness::new();
    harness.setup();

    let frame = sbc_frame(&harness);
    // One 16x8 frame carries 256 interleaved samples and the ring holds 8192,
    // so more than 32 packets fill the output. Keep each SDU below the MTU.
    for sequence in 0..40u16 {
        let packet = media_packet(
            sequence,
            u32::from(sequence) * 128,
            0x1234_5678,
            rtp::DEFAULT_PAYLOAD_TYPE,
            &frame,
            1,
        );
        harness.send_media(&packet);
    }

    let stats = harness.sink.stats();
    assert_eq!(stats.received, 40);
    assert!(stats.overruns > 0, "no overrun was counted: {stats:?}");
    assert!(
        harness.sink_events.iter().any(|event| matches!(
            event,
            A2dpEvent::PcmOverrun { frames, .. } if *frames > 0
        )),
        "sink did not report the overrun: {:?}",
        harness.sink_events
    );
}

#[test]
fn sink_reports_rtp_loss_and_reordering() {
    let mut harness = Harness::new();
    harness.setup();

    let frame = sbc_frame(&harness);
    harness.send_media(&media_packet(
        10,
        0,
        0x1234_5678,
        rtp::DEFAULT_PAYLOAD_TYPE,
        &frame,
        1,
    ));
    // Sequence 12 arrives first and is held in the reorder buffer.
    harness.send_media(&media_packet(
        12,
        256,
        0x1234_5678,
        rtp::DEFAULT_PAYLOAD_TYPE,
        &frame,
        1,
    ));
    assert_eq!(harness.sink.stats().received, 1);
    assert_eq!(harness.sink.stats().reordered, 1);
    assert_eq!(harness.sink.stats().lost, 0, "loss waits for the window");

    // The skipped packet arrives inside the jitter window, filling the gap.
    harness.send_media(&media_packet(
        11,
        128,
        0x1234_5678,
        rtp::DEFAULT_PAYLOAD_TYPE,
        &frame,
        1,
    ));
    let stats = harness.sink.stats();
    assert_eq!(stats.received, 3);
    assert_eq!(stats.reordered, 1);
    assert_eq!(stats.lost, 0, "reordering must not report loss");
    assert_eq!(stats.late, 0);
    assert!(
        !harness
            .sink_events
            .iter()
            .any(|event| matches!(event, A2dpEvent::RtpLoss { .. })),
        "reordered packets must not emit RtpLoss: {:?}",
        harness.sink_events
    );

    // A real gap is reported only after the jitter deadline expires.
    harness.send_media(&media_packet(
        14,
        512,
        0x1234_5678,
        rtp::DEFAULT_PAYLOAD_TYPE,
        &frame,
        1,
    ));
    assert_eq!(harness.sink.stats().received, 3);
    assert_eq!(harness.sink.stats().lost, 0);
    harness.pair.now = harness.pair.now.wrapping_add(Duration::from_millis(50));
    let now = harness.pair.now;
    harness.sink.handle_timeout(now);
    harness.collect_events();
    let stats = harness.sink.stats();
    assert_eq!(stats.received, 4);
    assert_eq!(stats.lost, 1);
    assert!(
        harness
            .sink_events
            .iter()
            .any(|event| matches!(event, A2dpEvent::RtpLoss { lost: 1, .. })),
        "sink did not report the sequence gap: {:?}",
        harness.sink_events
    );
}

#[test]
fn sink_jitter_target_drops_late_packets() {
    let tight_config = SinkConfig {
        jitter_target: 64,
        ..SinkConfig::default()
    };
    let mut tight = Harness::with_configs(SourceConfig::default(), tight_config);
    tight.setup();

    let frame = sbc_frame(&tight);
    tight.send_media(&media_packet(
        1,
        0,
        0x1234_5678,
        rtp::DEFAULT_PAYLOAD_TYPE,
        &frame,
        1,
    ));
    tight.send_media(&media_packet(
        2,
        128,
        0x1234_5678,
        rtp::DEFAULT_PAYLOAD_TYPE,
        &frame,
        1,
    ));
    // 64 samples behind the newest timestamp exceeds the configured window.
    tight.send_media(&media_packet(
        3,
        64,
        0x1234_5678,
        rtp::DEFAULT_PAYLOAD_TYPE,
        &frame,
        1,
    ));

    let tight_stats = tight.sink.stats();
    assert_eq!(tight_stats.received, 2);
    assert_eq!(tight_stats.late, 1);

    // The same packet is inside the default 1024-unit window.
    let mut relaxed = Harness::new();
    relaxed.setup();
    let frame = sbc_frame(&relaxed);
    for (sequence, timestamp) in [(1, 0), (2, 128), (3, 64)] {
        relaxed.send_media(&media_packet(
            sequence,
            timestamp,
            0x1234_5678,
            rtp::DEFAULT_PAYLOAD_TYPE,
            &frame,
            1,
        ));
    }

    let relaxed_stats = relaxed.sink.stats();
    assert_eq!(relaxed_stats.received, 3);
    assert_eq!(relaxed_stats.late, 0);
}

#[test]
fn sink_counts_malformed_rtp_and_sbc_packets() {
    let mut harness = Harness::new();
    harness.setup();

    let frame = sbc_frame(&harness);
    let ssrc = 0x1234_5678;
    let payload_type = rtp::DEFAULT_PAYLOAD_TYPE;

    // The first media packet validates the channel; subsequent malformed
    // packets exercise the profile's own parsing without tearing down AVDTP.
    harness.send_media(&media_packet(1, 0, ssrc, payload_type, &frame, 1));
    assert_eq!(harness.sink.stats().received, 1);

    // Truncated fixed header.
    harness.send_media(&[0x80, 0x60, 0x00]);

    // Unsupported RTP version (1).
    let mut bad_version = media_packet(2, 128, ssrc, payload_type, &frame, 1);
    bad_version[0] = 0x40;
    harness.send_media(&bad_version);

    // Payload type that was not negotiated.
    harness.send_media(&media_packet(3, 256, ssrc, payload_type + 1, &frame, 1));

    // A zero frame count is not a valid A2DP media payload.
    let mut zero_frames = media_packet(4, 384, ssrc, payload_type, &frame, 1);
    zero_frames[rtp::HEADER_LEN] = 0;
    zero_frames.truncate(rtp::HEADER_LEN + 1);
    harness.send_media(&zero_frames);

    // Header without a media payload.
    let mut no_payload = media_packet(5, 512, ssrc, payload_type, &frame, 1);
    no_payload.truncate(rtp::HEADER_LEN);
    harness.send_media(&no_payload);

    // A frame whose SBC sync word is corrupted.
    let mut bad_sbc = media_packet(6, 640, ssrc, payload_type, &frame, 1);
    bad_sbc[rtp::HEADER_LEN + 1] = 0;
    harness.send_media(&bad_sbc);

    // Claims two frames but carries one.
    let mut short_payload = media_packet(7, 768, ssrc, payload_type, &frame, 1);
    short_payload[rtp::HEADER_LEN] = 2;
    harness.send_media(&short_payload);

    let stats = harness.sink.stats();
    assert_eq!(stats.received, 1, "only the valid packet was decoded");
    assert_eq!(stats.malformed, 7, "every malformed packet was counted");
    assert_eq!(
        harness.sink.state(),
        bt_classic_a2dp::SinkState::Streaming,
        "malformed media must not tear down the stream"
    );
}

#[test]
fn sink_rejects_a_first_media_packet_that_is_not_rtp() {
    let mut harness = Harness::new();
    harness.setup();

    // The sink decodes the borrowed input directly, so the first-packet RTP
    // validation now runs through `validate_media_data` rather than the AVDTP
    // buffering path. A signaling-shaped payload must still be rejected.
    harness.send_media(&[0x00, 0x18, 0x04]);

    assert!(
        harness
            .sink_events
            .iter()
            .any(|event| matches!(event, bt_classic_a2dp::A2dpEvent::Error(_))),
        "non-RTP media must surface an error: {:?}",
        harness.sink_events
    );
    assert_eq!(harness.sink.stats().received, 0);
    assert_eq!(
        harness.sink.stats().malformed,
        1,
        "the rejected first media packet is counted as malformed"
    );
}

#[test]
fn media_channel_loss_stops_both_sides() {
    let mut harness = Harness::new();
    harness.setup();

    let media = harness.source.media_cid().unwrap();
    harness.pair.a.l2cap_disconnect(media).unwrap();
    harness.pair.pump();
    harness.drive();

    assert_eq!(harness.source.state(), bt_classic_a2dp::SourceState::Idle);
    assert_eq!(
        harness.sink.state(),
        bt_classic_a2dp::SinkState::Listening,
        "a listening sink must return to Listening after the stream is lost"
    );
    assert!(harness.source.session().stream().is_none());
    assert!(harness.sink.session().stream().is_none());
    assert!(harness.source.media_cid().is_none());
    assert!(harness.sink.media_cid().is_none());
}

#[test]
fn reconfigure_after_suspend_preserves_state() {
    let mut harness = Harness::new();
    harness.setup();

    harness.source.suspend(harness.pair.now).unwrap();
    harness.drive();
    assert_eq!(
        harness.source.state(),
        bt_classic_a2dp::SourceState::Suspended
    );
    assert_eq!(harness.sink.state(), bt_classic_a2dp::SinkState::Suspended);
    harness.source_events.clear();
    harness.sink_events.clear();

    let reconfigured = bt_classic_sbc::Config {
        frequency: bt_classic_sbc::SamplingFrequency::Hz44100,
        channel_mode: bt_classic_sbc::ChannelMode::JointStereo,
        blocks: bt_classic_sbc::Blocks::Sixteen,
        subbands: bt_classic_sbc::Subbands::Eight,
        allocation: bt_classic_sbc::AllocationMethod::Loudness,
        bitpool: 35,
    };
    harness
        .sink
        .reconfigure(harness.pair.now, reconfigured)
        .unwrap();
    harness.drive();

    assert_eq!(
        harness.source.state(),
        bt_classic_a2dp::SourceState::Suspended
    );
    assert_eq!(harness.sink.state(), bt_classic_a2dp::SinkState::Suspended);
    assert_eq!(
        harness.source.codec().map(|codec| codec.sbc),
        Some(reconfigured)
    );
    assert_eq!(
        harness.sink.codec().map(|codec| codec.sbc),
        Some(reconfigured)
    );
    assert!(
        harness
            .source_events
            .iter()
            .all(|event| !matches!(event, A2dpEvent::Error(_)))
    );
    assert!(
        harness
            .sink_events
            .iter()
            .all(|event| !matches!(event, A2dpEvent::Error(_)))
    );

    harness.source.resume(harness.pair.now).unwrap();
    harness.drive();
    assert_eq!(
        harness.source.state(),
        bt_classic_a2dp::SourceState::Streaming
    );
    assert_eq!(harness.sink.state(), bt_classic_a2dp::SinkState::Streaming);
}

#[test]
fn source_reconnects_over_the_existing_signaling_channel() {
    let mut harness = Harness::new();
    harness.setup();

    harness.source.close(harness.pair.now).unwrap();
    harness.drive();
    assert_eq!(harness.source.state(), bt_classic_a2dp::SourceState::Idle);
    assert_eq!(harness.sink.state(), bt_classic_a2dp::SinkState::Listening);
    assert!(harness.source.session().signaling_cid().is_some());
    assert!(harness.sink.session().signaling_cid().is_some());
    assert!(harness.source.session().stream().is_none());
    assert!(harness.sink.session().stream().is_none());

    harness.source_events.clear();
    harness.sink_events.clear();
    harness
        .source
        .connect(harness.pair.now, support::stack::PEER_B)
        .unwrap();
    harness.wait_for_streaming();
    assert_eq!(
        harness.source.state(),
        bt_classic_a2dp::SourceState::Streaming
    );
    assert_eq!(harness.sink.state(), bt_classic_a2dp::SinkState::Streaming);
}

#[test]
fn source_connect_direct_skips_sdp_discovery() {
    let mut harness = Harness::new();
    let handle = harness.pair.handle;
    let now = harness.pair.now;
    harness.sink.listen(now).unwrap();

    harness
        .source
        .connect_direct(now, handle, support::stack::PEER_B)
        .unwrap();
    assert_eq!(
        harness.source.state(),
        bt_classic_a2dp::SourceState::Connecting,
        "connect_direct must open AVDTP without an SDP pass"
    );

    harness.wait_for_streaming();
    assert_eq!(
        harness.source.state(),
        bt_classic_a2dp::SourceState::Streaming
    );
    assert_eq!(harness.sink.state(), bt_classic_a2dp::SinkState::Streaming);
}

#[test]
fn sink_connect_direct_skips_sdp_discovery() {
    let mut harness = Harness::new();
    let handle = harness.pair.handle;
    let now = harness.pair.now;

    harness
        .sink
        .connect_direct(now, handle, support::stack::PEER_A)
        .unwrap();
    assert_eq!(
        harness.sink.state(),
        bt_classic_a2dp::SinkState::Connecting,
        "connect_direct must open AVDTP without an SDP pass"
    );

    harness.wait_for_streaming();
    assert_eq!(
        harness.source.state(),
        bt_classic_a2dp::SourceState::Streaming
    );
    assert_eq!(harness.sink.state(), bt_classic_a2dp::SinkState::Streaming);
}

#[test]
fn sink_disconnect_tears_down_the_session() {
    let mut harness = Harness::new();
    harness.setup();

    harness.sink.disconnect(harness.pair.now).unwrap();
    harness.drive();

    assert_eq!(harness.sink.state(), bt_classic_a2dp::SinkState::Idle);
    assert_eq!(harness.source.state(), bt_classic_a2dp::SourceState::Idle);
    assert!(harness.sink.session().stream().is_none());
    assert!(harness.source.session().stream().is_none());
    assert!(harness.sink.media_cid().is_none());
    assert!(harness.source.media_cid().is_none());
}
