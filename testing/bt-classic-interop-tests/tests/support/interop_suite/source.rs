//! Our A2DP source against a peer sink.

use std::time::{Duration as StdDuration, Instant as StdInstant};

use bt_classic_a2dp::avdtp::SessionConfig;
use bt_classic_a2dp::{A2dpEvent, A2dpSource, SourceConfig, SourceState};
use bt_classic_core::{Event as CoreEvent, SecurityRequirements};
use bt_classic_sbc::{AllocationMethod, Blocks, ChannelMode, SamplingFrequency, Subbands};
use bt_core::Status;

use super::super::a2dp::{
    PACKETS, SessionOptions, SourceHarness, event_count, fill_pcm, pump_source,
    pump_source_recording, send_media, wait_source_state, wait_source_streaming,
};
use super::super::interop::{PEER_ADDR, PeerRole, PeerScenario, secure_link};
use super::Backend;
use super::assertions::{assert_encrypted_outcome, assert_source_streamed, assert_valid};
use super::config::{sbc_config, source_config_for};
use super::session::{
    CONNECT_TIMEOUT, STREAM_TIMEOUT, drain_source, finish_peer, require_success,
    start_direct_source, start_source, stream_source_packets,
};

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

    assert_source_streamed::<B>(&outcome, produced);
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
    assert!(security.encrypted(), "link is not encrypted: {security:?}");
    assert_eq!(security.key_size, 16, "unexpected key size: {security:?}");

    let produced = stream_source_packets(&mut session, &mut source, PACKETS);
    assert!(
        session
            .link
            .stack
            .security(handle)
            .is_some_and(|state| state.encrypted()),
        "the link stopped being encrypted while streaming"
    );

    let outcome = finish_peer(&mut session);
    require_success(&outcome);

    assert_encrypted_outcome::<B>(&outcome);
    assert_source_streamed::<B>(&outcome, produced);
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
    let mut source = A2dpSource::new(
        config,
        bt_classic_tests::support::pcm::pcm_ring_i16(bt_classic_a2dp::source::DEFAULT_PCM_SAMPLES),
    )
    .expect("create source");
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
    assert!(security.encrypted(), "link is not encrypted");

    source
        .handle_core_event(
            session.clock.now(),
            &CoreEvent::EncryptionChanged {
                handle,
                status: Status::SUCCESS,
                encryption: security.encryption,
                key_size: (security.key_size != 0).then_some(security.key_size),
                security,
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
    assert_source_streamed::<B>(&outcome, produced);
    assert_encrypted_outcome::<B>(&outcome);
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
    assert_source_streamed::<B>(&outcome, produced);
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

    assert_source_streamed::<B>(&outcome, produced);
    if B::REPORTS.configured_seid {
        assert_eq!(
            outcome
                .u32("configured_seid")
                .expect("configured_seid field"),
            2,
            "the source did not skip the AAC endpoint"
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
