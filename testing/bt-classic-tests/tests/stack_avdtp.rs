//! Two-stack AVDTP signaling, stream setup, and media-channel tests.

mod support;

use bt_classic_a2dp::Error;
use bt_classic_a2dp::avdtp::{
    CapabilityRejection, Event, MediaType, ProtocolError, RejectDetail, SepType, Session,
    SessionConfig, SignalId, StreamState,
};
use bt_classic_core::{
    ChannelId, ConnectionResult, EncryptionEnabled, Event as CoreEvent, L2capAction,
    SecurityRequirements, SecurityState,
};
use bt_classic_tests::support::{
    a2dp::{PSM, policy},
    avdtp as shared_avdtp,
    pending::PendingL2cap,
    record::drain_core,
};
use bt_core::{BdAddr, Status};

use support::stack::Pair;

/// Media Transport + SBC Media Codec (44.1/48 kHz, all channel modes, 16
/// blocks, 8 subbands, SNR/loudness, bitpool 2..53) + Delay Reporting.
const CAPS: &[u8] = &[
    0x01, 0x00, // Media Transport
    0x07, 0x06, 0x00, 0x00, 0x33, 0x27, 0x02, 0x35, // SBC
    0x08, 0x00, // Delay Reporting
];

/// The same capabilities without Delay Reporting.
const CAPS_NO_DELAY: &[u8] = &[
    0x01, 0x00, // Media Transport
    0x07, 0x06, 0x00, 0x00, 0x33, 0x27, 0x02, 0x35, // SBC
];

/// Media Codec only, as carried by Reconfigure.
const CODEC_CAPS: &[u8] = &[
    0x07, 0x06, 0x00, 0x00, 0x33, 0x27, 0x02, 0x35, // SBC
];

/// Drives both stacks and sessions until all queued work settles.
fn drive(pair: &mut Pair, a: &mut Session, b: &mut Session) {
    let mut pending_a = PendingL2cap::default();
    let mut pending_b = PendingL2cap::default();

    for _ in 0..512 {
        let mut progressed = false;

        for event in drain_core(&mut pair.a) {
            if let Some(input) = shared_avdtp::input(&event) {
                progressed |= a.handle_core_event(pair.now, &input).is_ok();
            }
        }
        for event in drain_core(&mut pair.b) {
            if let Some(input) = shared_avdtp::input(&event) {
                progressed |= b.handle_core_event(pair.now, &input).is_ok();
            }
        }

        if !pending_a.is_empty() {
            pending_a.retry(&mut pair.a, pair.now).unwrap();
            progressed = true;
        }
        if !pending_b.is_empty() {
            pending_b.retry(&mut pair.b, pair.now).unwrap();
            progressed = true;
        }

        while let Some(action) = a.poll_action() {
            shared_avdtp::apply_action(&mut pair.a, pair.now, action, &mut pending_a).unwrap();
            progressed = true;
        }
        while let Some(action) = b.poll_action() {
            shared_avdtp::apply_action(&mut pair.b, pair.now, action, &mut pending_b).unwrap();
            progressed = true;
        }

        pair.pump();

        if !progressed && pending_a.is_empty() && pending_b.is_empty() {
            return;
        }
    }

    panic!("AVDTP simulation did not settle");
}

fn drain_events(session: &mut Session) -> Vec<Event> {
    let mut events = Vec::new();
    while let Some(event) = session.poll_event() {
        events.push(event);
    }
    events
}

fn setup() -> (Pair, Session, Session) {
    let mut pair = Pair::new(1024);
    pair.a
        .register_psm(bt_classic_core::Psm::new(PSM).unwrap(), policy())
        .unwrap();
    pair.b
        .register_psm(bt_classic_core::Psm::new(PSM).unwrap(), policy())
        .unwrap();
    pair.pump();

    let mut a = Session::new(SessionConfig::default()).unwrap();
    let mut b = Session::new(SessionConfig::default()).unwrap();
    a.add_local_sep(1, SepType::Source, MediaType::Audio, CAPS)
        .unwrap();
    b.add_local_sep(1, SepType::Sink, MediaType::Audio, CAPS)
        .unwrap();
    (pair, a, b)
}

fn connect(pair: &mut Pair, a: &mut Session, b: &mut Session) {
    a.connect_signaling(pair.now, pair.handle).unwrap();
    drive(pair, a, b);
    assert!(a.signaling_cid().is_some());
    assert!(b.signaling_cid().is_some());
}

/// Runs discovery, configuration, and opening until both sessions own an open
/// stream and media channel.
fn open_stream(pair: &mut Pair, a: &mut Session, b: &mut Session) {
    connect(pair, a, b);
    a.discover(pair.now).unwrap();
    drive(pair, a, b);
    a.get_capabilities(pair.now, 1).unwrap();
    drive(pair, a, b);
    a.set_configuration(pair.now, 1, 1, CAPS).unwrap();
    drive(pair, a, b);
    a.open(pair.now, 1).unwrap();
    drive(pair, a, b);
    assert_eq!(a.stream().unwrap().state, StreamState::Open);
    assert_eq!(b.stream().unwrap().state, StreamState::Open);
    assert!(a.media_cid().is_some());
    assert!(b.media_cid().is_some());
    // Drop the events produced while reaching the open state.
    let _ = drain_events(a);
    let _ = drain_events(b);
}

/// Sends `Start` and returns the transaction label of the serialized command.
fn start_command(pair: &mut Pair, a: &mut Session) -> u8 {
    a.start(pair.now, 1).unwrap();
    let action = a.poll_action().expect("start command");
    match action {
        L2capAction::Send { data, .. } => {
            assert_eq!(data[1], SignalId::Start.as_raw());
            data[0] >> 4
        }
        other => panic!("unexpected action {other:?}"),
    }
}

#[test]
fn discover_configure_open_stream_and_close() {
    let (mut pair, mut a, mut b) = setup();
    connect(&mut pair, &mut a, &mut b);

    assert!(
        drain_events(&mut a)
            .iter()
            .any(|event| matches!(event, Event::SignalingConnected { .. }))
    );
    assert!(
        drain_events(&mut b)
            .iter()
            .any(|event| matches!(event, Event::SignalingConnected { .. }))
    );

    a.discover(pair.now).unwrap();
    drive(&mut pair, &mut a, &mut b);
    let events = drain_events(&mut a);
    assert!(events.iter().any(|event| matches!(
        event,
        Event::EndpointDiscovered {
            seid: 1,
            tsep: SepType::Sink,
            media_type: MediaType::Audio,
            ..
        }
    )));
    assert!(events.iter().any(|event| matches!(
        event,
        Event::DiscoveryComplete {
            count: 1,
            truncated: false
        }
    )));
    assert_eq!(a.remote_seps().len(), 1);

    a.get_capabilities(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);
    assert!(
        drain_events(&mut a)
            .iter()
            .any(|event| matches!(event, Event::CapabilitiesReceived { seid: 1 }))
    );
    let remote = a.remote_sep(1).expect("remote sink");
    assert_eq!(remote.capabilities(), CAPS);

    a.set_configuration(pair.now, 1, 1, CAPS).unwrap();
    drive(&mut pair, &mut a, &mut b);
    assert!(
        drain_events(&mut a)
            .iter()
            .any(|event| matches!(event, Event::Configured { .. }))
    );
    assert!(
        drain_events(&mut b)
            .iter()
            .any(|event| matches!(event, Event::Configured { .. }))
    );
    assert_eq!(a.stream().unwrap().state, StreamState::Configured);

    a.open(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);
    assert_eq!(a.stream().unwrap().state, StreamState::Open);
    assert_eq!(b.stream().unwrap().state, StreamState::Open);
    assert!(a.media_cid().is_some());
    assert!(b.media_cid().is_some());
    assert!(
        drain_events(&mut a)
            .iter()
            .any(|event| matches!(event, Event::MediaConnected { .. }))
    );
    let media = a.media_cid().unwrap();
    assert_eq!(
        pair.a.l2cap_channel(media).unwrap().mode,
        bt_classic_core::L2capMode::Basic
    );

    a.start(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);
    assert_eq!(a.stream().unwrap().state, StreamState::Streaming);
    assert_eq!(b.stream().unwrap().state, StreamState::Streaming);

    a.suspend(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);
    assert_eq!(a.stream().unwrap().state, StreamState::Open);
    assert_eq!(b.stream().unwrap().state, StreamState::Open);

    a.close(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);
    assert!(a.stream().is_none());
    assert!(b.stream().is_none());
    assert!(a.media_cid().is_none());
    assert!(b.media_cid().is_none());
    assert_eq!(a.local_seps()[0].state, StreamState::Idle);
    assert_eq!(b.local_seps()[0].state, StreamState::Idle);
}

#[test]
fn accept_with_an_echoed_seid_is_tolerated() {
    // Some sinks echo the ACP SEID in the Accept even though AVDTP defines an
    // empty body for Start, Open, Close, Suspend, and Set Configuration. The
    // response must still complete the transaction.
    let (mut pair, mut a, mut b) = setup();
    open_stream(&mut pair, &mut a, &mut b);
    let signaling = a.signaling_cid().unwrap();
    let transaction = start_command(&mut pair, &mut a);
    let packet = [(transaction << 4) | 0x02, SignalId::Start.as_raw(), 0x04];
    let malformed = a.counters().malformed_packets;
    a.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &packet,
        },
    )
    .unwrap();

    assert!(
        drain_events(&mut a)
            .iter()
            .any(|event| matches!(event, Event::Started { .. }))
    );
    assert_eq!(a.stream().unwrap().state, StreamState::Streaming);
    assert_eq!(a.counters().malformed_packets, malformed + 1);
    let _ = b;
}

#[test]
fn reject_without_the_acp_seid_is_reported() {
    // A misbehaving sink may send only the error code in a Start Reject, while
    // AVDTP specifies ACP SEID plus error code. Report the rejection instead of
    // treating the whole response as malformed.
    let (mut pair, mut a, mut b) = setup();
    open_stream(&mut pair, &mut a, &mut b);
    let signaling = a.signaling_cid().unwrap();
    let transaction = start_command(&mut pair, &mut a);
    let packet = [
        (transaction << 4) | 0x03,
        SignalId::Start.as_raw(),
        ProtocolError::BadState.as_raw(),
    ];
    let malformed = a.counters().malformed_packets;
    a.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &packet,
        },
    )
    .unwrap();

    assert!(drain_events(&mut a).iter().any(|event| matches!(
        event,
        Event::Rejected {
            signal: SignalId::Start,
            error: ProtocolError::BadState,
            detail: None,
        }
    )));
    assert_eq!(a.counters().malformed_packets, malformed + 1);
    // The server side keeps its stream open when the command is rejected.
    assert_eq!(a.stream().unwrap().state, StreamState::Open);
    let _ = b;
}

#[test]
fn start_reject_reports_the_failing_acp_seid() {
    let (mut pair, mut a, mut b) = setup();
    open_stream(&mut pair, &mut a, &mut b);
    let signaling = a.signaling_cid().unwrap();
    let transaction = start_command(&mut pair, &mut a);
    let packet = [
        (transaction << 4) | 0x03,
        SignalId::Start.as_raw(),
        0x04,
        ProtocolError::BadState.as_raw(),
    ];
    a.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &packet,
        },
    )
    .unwrap();

    assert!(drain_events(&mut a).iter().any(|event| matches!(
        event,
        Event::Rejected {
            signal: SignalId::Start,
            error: ProtocolError::BadState,
            detail: Some(RejectDetail::AcpSeid(1)),
        }
    )));
    assert_eq!(a.stream().unwrap().state, StreamState::Open);
    let _ = b;
}

#[test]
fn inbound_set_configuration_and_reconfigure_rejects_carry_a_service_category() {
    let (mut pair, mut a, mut b) = setup();
    connect(&mut pair, &mut a, &mut b);
    let signaling = b.signaling_cid().unwrap();

    // Unknown ACP SEID 2 in Set Configuration.
    let set_configuration = [
        0x60,
        SignalId::SetConfiguration.as_raw(),
        0x08,
        0x04,
        0x01,
        0x00,
    ];
    b.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &set_configuration,
        },
    )
    .unwrap();
    match b.poll_action().expect("set configuration reject") {
        L2capAction::Send { data, .. } => {
            assert_eq!(
                data,
                &[
                    0x63,
                    SignalId::SetConfiguration.as_raw(),
                    0x00,
                    ProtocolError::BadAcpSeid.as_raw()
                ]
            );
        }
        other => panic!("unexpected action {other:?}"),
    }
    b.handle_core_event(pair.now, &CoreEvent::L2capTxReady { cid: signaling })
        .unwrap();

    // No stream is open, so Reconfigure rejects with BAD_STATE.
    let reconfigure = [0x70, SignalId::Reconfigure.as_raw(), 0x04, 0x07, 0x00];
    b.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &reconfigure,
        },
    )
    .unwrap();
    match b.poll_action().expect("reconfigure reject") {
        L2capAction::Send { data, .. } => {
            assert_eq!(
                data,
                &[
                    0x73,
                    SignalId::Reconfigure.as_raw(),
                    0x00,
                    ProtocolError::BadState.as_raw()
                ]
            );
        }
        other => panic!("unexpected action {other:?}"),
    }
    let _ = &mut a;
}

#[test]
fn multi_seid_start_and_suspend_report_the_first_failing_seid() {
    let (mut pair, mut a, mut b) = setup();
    open_stream(&mut pair, &mut a, &mut b);
    let signaling = b.signaling_cid().unwrap();

    // Start SEID 1 (open) and unknown SEID 2 in one command. SEID 1 starts,
    // then SEID 2 fails with BAD_ACP_SEID instead of BAD_LENGTH.
    let start = [0x60, SignalId::Start.as_raw(), 0x04, 0x08];
    b.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &start,
        },
    )
    .unwrap();
    match b.poll_action().expect("start reject") {
        L2capAction::Send { data, .. } => {
            assert_eq!(
                data,
                &[
                    0x63,
                    SignalId::Start.as_raw(),
                    0x08,
                    ProtocolError::BadAcpSeid.as_raw()
                ]
            );
        }
        other => panic!("unexpected action {other:?}"),
    }
    assert_eq!(b.stream().unwrap().state, StreamState::Streaming);
    assert!(
        drain_events(&mut b)
            .iter()
            .any(|event| matches!(event, Event::Started { .. }))
    );
    b.handle_core_event(pair.now, &CoreEvent::L2capTxReady { cid: signaling })
        .unwrap();

    // Suspend SEID 1 (streaming) and SEID 2 in one command.
    let suspend = [0x70, SignalId::Suspend.as_raw(), 0x04, 0x08];
    b.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &suspend,
        },
    )
    .unwrap();
    match b.poll_action().expect("suspend reject") {
        L2capAction::Send { data, .. } => {
            assert_eq!(
                data,
                &[
                    0x73,
                    SignalId::Suspend.as_raw(),
                    0x08,
                    ProtocolError::BadAcpSeid.as_raw()
                ]
            );
        }
        other => panic!("unexpected action {other:?}"),
    }
    assert_eq!(b.stream().unwrap().state, StreamState::Open);
    let _ = &mut a;
}

#[test]
fn malformed_start_command_reject_still_carries_the_seid_field() {
    let (mut pair, mut a, mut b) = setup();
    connect(&mut pair, &mut a, &mut b);
    let signaling = b.signaling_cid().unwrap();

    // Start with no ACP SEID: BAD_LENGTH with the mandatory two-octet body.
    let start = [0x60, SignalId::Start.as_raw()];
    b.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &start,
        },
    )
    .unwrap();
    match b.poll_action().expect("start reject") {
        L2capAction::Send { data, .. } => {
            assert_eq!(
                data,
                &[
                    0x63,
                    SignalId::Start.as_raw(),
                    0x00,
                    ProtocolError::BadLength.as_raw()
                ]
            );
        }
        other => panic!("unexpected action {other:?}"),
    }
    let _ = &mut a;
}

#[test]
fn get_all_capabilities_returns_the_endpoint_capabilities() {
    let (mut pair, mut a, mut b) = setup();
    connect(&mut pair, &mut a, &mut b);
    a.discover(pair.now).unwrap();
    drive(&mut pair, &mut a, &mut b);

    a.get_all_capabilities(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);

    assert_eq!(a.remote_sep(1).unwrap().capabilities(), CAPS);
    assert!(
        drain_events(&mut a)
            .iter()
            .any(|event| matches!(event, Event::CapabilitiesReceived { seid: 1 }))
    );
}

#[test]
fn media_flush_timeout_is_advertised_for_media_only() {
    let config = SessionConfig {
        media_flush_timeout: Some(150),
        ..SessionConfig::default()
    };
    let mut pair = Pair::new(1024);
    pair.a
        .register_psm(bt_classic_core::Psm::new(PSM).unwrap(), policy())
        .unwrap();
    pair.b
        .register_psm(bt_classic_core::Psm::new(PSM).unwrap(), policy())
        .unwrap();
    pair.pump();

    let mut a = Session::new(config).unwrap();
    let mut b = Session::new(config).unwrap();
    a.add_local_sep(1, SepType::Source, MediaType::Audio, CAPS)
        .unwrap();
    b.add_local_sep(1, SepType::Sink, MediaType::Audio, CAPS)
        .unwrap();

    connect(&mut pair, &mut a, &mut b);
    a.discover(pair.now).unwrap();
    drive(&mut pair, &mut a, &mut b);
    a.set_configuration(pair.now, 1, 1, CAPS).unwrap();
    drive(&mut pair, &mut a, &mut b);
    a.open(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);

    let signaling = a.signaling_cid().unwrap();
    let media_a = a.media_cid().unwrap();
    let media_b = b.media_cid().unwrap();
    assert_eq!(
        pair.a.l2cap_channel(signaling).unwrap().flush_timeout,
        None,
        "signaling stays Basic without the optional flush timeout"
    );
    assert_eq!(
        pair.a.l2cap_channel(media_a).unwrap().flush_timeout,
        Some(150)
    );
    assert_eq!(
        pair.b.l2cap_channel(media_b).unwrap().flush_timeout,
        Some(150)
    );
}

#[test]
fn inbound_setup_is_accepted_and_streams() {
    let (mut pair, mut a, mut b) = setup();
    connect(&mut pair, &mut a, &mut b);

    // The sink (B) initiates the stream setup after discovering the source.
    b.discover(pair.now).unwrap();
    drive(&mut pair, &mut a, &mut b);
    b.get_capabilities(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);
    b.set_configuration(pair.now, 1, 1, CAPS).unwrap();
    drive(&mut pair, &mut a, &mut b);
    assert_eq!(a.stream().unwrap().state, StreamState::Configured);
    assert_eq!(b.stream().unwrap().state, StreamState::Configured);

    b.open(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);
    assert!(a.media_cid().is_some());
    assert!(b.media_cid().is_some());

    b.start(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);
    assert_eq!(a.stream().unwrap().state, StreamState::Streaming);
    assert_eq!(b.stream().unwrap().state, StreamState::Streaming);
}

#[test]
fn fragmentation_is_reassembled() {
    let mut pair = Pair::new(1024);
    pair.a
        .register_psm(bt_classic_core::Psm::new(PSM).unwrap(), policy())
        .unwrap();
    pair.b
        .register_psm(bt_classic_core::Psm::new(PSM).unwrap(), policy())
        .unwrap();
    pair.pump();

    let config = SessionConfig {
        max_signal_packet: 8,
        ..SessionConfig::default()
    };
    let mut a = Session::new(config).unwrap();
    let mut b = Session::new(config).unwrap();
    a.add_local_sep(1, SepType::Source, MediaType::Audio, CAPS)
        .unwrap();
    b.add_local_sep(1, SepType::Sink, MediaType::Audio, CAPS)
        .unwrap();

    connect(&mut pair, &mut a, &mut b);
    a.discover(pair.now).unwrap();
    drive(&mut pair, &mut a, &mut b);
    a.get_capabilities(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);
    assert!(
        drain_events(&mut a)
            .iter()
            .any(|event| matches!(event, Event::CapabilitiesReceived { seid: 1 }))
    );
    assert_eq!(a.remote_sep(1).unwrap().capabilities(), CAPS);
}

#[test]
fn fragmented_message_announces_the_total_packet_count() {
    let mut pair = Pair::new(1024);
    pair.a
        .register_psm(bt_classic_core::Psm::new(PSM).unwrap(), policy())
        .unwrap();
    pair.b
        .register_psm(bt_classic_core::Psm::new(PSM).unwrap(), policy())
        .unwrap();
    pair.pump();

    let config = SessionConfig {
        max_signal_packet: 8,
        ..SessionConfig::default()
    };
    let mut a = Session::new(config).unwrap();
    let mut b = Session::new(config).unwrap();
    a.add_local_sep(1, SepType::Source, MediaType::Audio, CAPS)
        .unwrap();
    b.add_local_sep(1, SepType::Sink, MediaType::Audio, CAPS)
        .unwrap();
    connect(&mut pair, &mut a, &mut b);

    // Inject a Get Capabilities command for SEID 1 directly on B's signaling
    // channel. B's CAPS response does not fit in one 8-octet signal packet, so
    // its first response fragment is a Start whose count must announce every
    // fragment, not a hard-coded 1.
    let command = [0x00, 0x02, 0x04];
    let event = CoreEvent::L2capData {
        handle: pair.handle,
        cid: b.signaling_cid().expect("signaling channel"),
        data: &command,
    };
    b.handle_core_event(pair.now, &event).unwrap();

    let action = b.poll_action().expect("first response fragment");
    let announced = match &action {
        L2capAction::Send { data, .. } => {
            assert_eq!((data[0] >> 2) & 0x03, 0x01, "expected a Start packet");
            data[1]
        }
        other => panic!("unexpected action {other:?}"),
    };
    assert!(
        announced >= 2,
        "fragmented message announced {announced} packets"
    );
}

#[test]
fn long_capability_list_is_reassembled_across_fragments() {
    let mut pair = Pair::new(1024);
    pair.a
        .register_psm(bt_classic_core::Psm::new(PSM).unwrap(), policy())
        .unwrap();
    pair.b
        .register_psm(bt_classic_core::Psm::new(PSM).unwrap(), policy())
        .unwrap();
    pair.pump();

    // 204-byte list: Media Transport plus a 200-byte Media Codec payload,
    // larger than both the old 64-byte capability cap and 128-byte message cap.
    let mut long_caps = Vec::from(&[0x01, 0x00, 0x07, 200u8][..]);
    long_caps.extend_from_slice(&[0x00, 0x00]);
    long_caps.resize(204, 0x55);

    let config = SessionConfig {
        max_signal_packet: 64,
        ..SessionConfig::default()
    };
    let mut a = Session::new(config).unwrap();
    let mut b = Session::new(config).unwrap();
    a.add_local_sep(1, SepType::Source, MediaType::Audio, &long_caps)
        .unwrap();
    b.add_local_sep(1, SepType::Sink, MediaType::Audio, &long_caps)
        .unwrap();

    connect(&mut pair, &mut a, &mut b);
    a.discover(pair.now).unwrap();
    drive(&mut pair, &mut a, &mut b);
    a.get_capabilities(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);
    assert_eq!(a.remote_sep(1).unwrap().capabilities(), long_caps);
    assert!(
        drain_events(&mut a)
            .iter()
            .any(|event| matches!(event, Event::CapabilitiesReceived { seid: 1 }))
    );
}

#[test]
fn fragmented_message_size_variations_and_restarts_are_tolerated() {
    let (mut pair, mut a, mut b) = setup();
    connect(&mut pair, &mut a, &mut b);
    let signaling = b.signaling_cid().unwrap();
    let _ = drain_events(&mut b);

    // Varying fragment sizes and an over-announced NOSP are accepted: include
    // the SEID in Start, an extra ignorable byte in Continue, and End early.
    let start = [0x14, 0x03, 0x02, 0x04];
    let continue_len = [0x18, 0x00];
    let end = [0x1c];
    b.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &start,
        },
    )
    .unwrap();
    b.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &continue_len,
        },
    )
    .unwrap();
    b.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &end,
        },
    )
    .unwrap();
    match b.poll_action().expect("get capabilities accept") {
        L2capAction::Send { data, .. } => {
            assert_eq!(data[0] & 0x03, 0x02);
            assert_eq!(data[1], SignalId::GetCapabilities.as_raw());
        }
        other => panic!("unexpected action {other:?}"),
    }
    b.handle_core_event(pair.now, &CoreEvent::L2capTxReady { cid: signaling })
        .unwrap();
    assert!(
        !drain_events(&mut b)
            .iter()
            .any(|event| matches!(event, Event::ProtocolError { .. }))
    );

    // A new Start while a fragment is active replaces the incomplete message.
    let incomplete = [0x14, 0x03, 0x02, 0x04];
    let complete_start = [0x14, 0x01, 0x02, 0x04];
    let complete_end = [0x1c];
    b.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &incomplete,
        },
    )
    .unwrap();
    b.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &complete_start,
        },
    )
    .unwrap();
    b.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &complete_end,
        },
    )
    .unwrap();
    assert!(matches!(b.poll_action(), Some(L2capAction::Send { .. })));
    assert!(
        !drain_events(&mut b)
            .iter()
            .any(|event| matches!(event, Event::ProtocolError { .. }))
    );
    let _ = &mut a;
}

#[test]
fn incomplete_fragment_times_out_as_a_timeout() {
    let (mut pair, mut a, mut b) = setup();
    connect(&mut pair, &mut a, &mut b);
    let signaling = b.signaling_cid().unwrap();
    let start = [0x14, 0x03, 0x02, 0x04];
    b.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &start,
        },
    )
    .unwrap();
    let deadline = b.next_deadline().expect("fragment deadline");
    let malformed = b.counters().malformed_packets;
    let timeouts = b.counters().timeouts;
    b.handle_timeout(deadline);
    assert_eq!(b.counters().timeouts, timeouts + 1);
    assert_eq!(b.counters().malformed_packets, malformed);
    assert!(drain_events(&mut b).iter().any(|event| matches!(
        event,
        Event::Timeout {
            signal: SignalId::GetCapabilities
        }
    )));
    let _ = &mut a;
}

#[test]
fn discover_without_local_seps_is_rejected() {
    let mut pair = Pair::new(1024);
    pair.a
        .register_psm(bt_classic_core::Psm::new(PSM).unwrap(), policy())
        .unwrap();
    pair.b
        .register_psm(bt_classic_core::Psm::new(PSM).unwrap(), policy())
        .unwrap();
    pair.pump();
    let mut a = Session::new(SessionConfig::default()).unwrap();
    let mut b = Session::new(SessionConfig::default()).unwrap();
    b.add_local_sep(1, SepType::Sink, MediaType::Audio, CAPS)
        .unwrap();
    connect(&mut pair, &mut a, &mut b);
    let signaling = a.signaling_cid().unwrap();

    let discover = [0x10, SignalId::Discover.as_raw()];
    a.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &discover,
        },
    )
    .unwrap();
    match a.poll_action().expect("discover reject") {
        L2capAction::Send { data, .. } => {
            assert_eq!(data, &[0x13, SignalId::Discover.as_raw(), 0x31]);
        }
        other => panic!("unexpected action {other:?}"),
    }
}

#[test]
fn discover_response_accepts_empty_and_tolerates_duplicates() {
    let (mut pair, mut a, mut b) = setup();
    connect(&mut pair, &mut a, &mut b);
    let signaling = a.signaling_cid().unwrap();
    let _ = drain_events(&mut a);

    // An empty Discover response (non-conforming sender) is tolerated as a
    // successful discovery with zero endpoints.
    a.discover(pair.now).unwrap();
    let transaction = match a.poll_action().expect("discover command") {
        L2capAction::Send { data, .. } => data[0] >> 4,
        other => panic!("unexpected action {other:?}"),
    };
    a.handle_core_event(pair.now, &CoreEvent::L2capTxReady { cid: signaling })
        .unwrap();
    let packet = [(transaction << 4) | 0x02, SignalId::Discover.as_raw()];
    a.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &packet,
        },
    )
    .unwrap();
    let events = drain_events(&mut a);
    assert!(events.iter().any(|event| matches!(
        event,
        Event::DiscoveryComplete {
            count: 0,
            truncated: false
        }
    )));
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, Event::ProtocolError { .. }))
    );

    // An odd-length response is still malformed.
    a.discover(pair.now).unwrap();
    let transaction = match a.poll_action().expect("discover command") {
        L2capAction::Send { data, .. } => data[0] >> 4,
        other => panic!("unexpected action {other:?}"),
    };
    a.handle_core_event(pair.now, &CoreEvent::L2capTxReady { cid: signaling })
        .unwrap();
    let odd = [(transaction << 4) | 0x02, SignalId::Discover.as_raw(), 0x04];
    a.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &odd,
        },
    )
    .unwrap();
    assert!(
        drain_events(&mut a)
            .iter()
            .any(|event| matches!(event, Event::ProtocolError { .. }))
    );

    // Duplicate SEIDs are tolerated, keeping the first entry.
    a.discover(pair.now).unwrap();
    let transaction = match a.poll_action().expect("discover command") {
        L2capAction::Send { data, .. } => data[0] >> 4,
        other => panic!("unexpected action {other:?}"),
    };
    let duplicate = [0x04, 0x00, 0x04, 0x00];
    let mut packet = Vec::from(&[(transaction << 4) | 0x02, SignalId::Discover.as_raw()][..]);
    packet.extend_from_slice(&duplicate);
    a.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &packet,
        },
    )
    .unwrap();
    assert_eq!(a.remote_seps().len(), 1);
    let events = drain_events(&mut a);
    assert!(events.iter().any(|event| matches!(
        event,
        Event::DiscoveryComplete {
            count: 1,
            truncated: false
        }
    )));
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, Event::ProtocolError { .. }))
    );
    let _ = &mut b;
}

#[test]
fn discover_response_beyond_cache_is_truncated_not_fatal() {
    let (mut pair, mut a, mut b) = setup();
    connect(&mut pair, &mut a, &mut b);
    let signaling = a.signaling_cid().unwrap();
    a.discover(pair.now).unwrap();
    let transaction = match a.poll_action().expect("discover command") {
        L2capAction::Send { data, .. } => data[0] >> 4,
        other => panic!("unexpected action {other:?}"),
    };
    let mut packet = Vec::from(&[(transaction << 4) | 0x02, SignalId::Discover.as_raw()][..]);
    for seid in 1..=9u8 {
        packet.extend_from_slice(&[seid << 2, 0x08]);
    }
    a.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &packet,
        },
    )
    .unwrap();
    assert_eq!(a.remote_seps().len(), 8);
    let events = drain_events(&mut a);
    assert!(events.iter().any(|event| matches!(
        event,
        Event::DiscoveryComplete {
            count: 8,
            truncated: true
        }
    )));
    let _ = &mut b;
}

#[test]
fn wrong_transaction_label_is_reported() {
    let (mut pair, mut a, mut b) = setup();
    connect(&mut pair, &mut a, &mut b);
    a.discover(pair.now).unwrap();
    // Consume the serialized Discover command from the session.
    let signaling = a.signaling_cid().unwrap();
    let action = a.poll_action().expect("discover command");
    assert!(matches!(action, L2capAction::Send { cid, .. } if cid == signaling));
    // Inject a response with the wrong transaction label directly.
    let packet = [0x12, 0x01, 0x04, 0x00];
    a.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &packet,
        },
    )
    .unwrap();
    assert!(
        drain_events(&mut a)
            .iter()
            .any(|event| matches!(event, Event::ProtocolError { .. }))
    );
    assert_eq!(a.counters().wrong_transaction_labels, 1);
    // The transaction remains outstanding.
    assert!(a.next_deadline().is_some());
    let _ = b;
}

#[test]
fn response_timeout_is_reported() {
    let config = SessionConfig {
        response_timeout: bt_core::Duration::from_millis(10),
        ..SessionConfig::default()
    };
    let mut pair = Pair::new(1024);
    pair.a
        .register_psm(bt_classic_core::Psm::new(PSM).unwrap(), policy())
        .unwrap();
    pair.b
        .register_psm(bt_classic_core::Psm::new(PSM).unwrap(), policy())
        .unwrap();
    pair.pump();

    let mut a = Session::new(config).unwrap();
    let mut b = Session::new(SessionConfig::default()).unwrap();
    a.add_local_sep(1, SepType::Source, MediaType::Audio, CAPS)
        .unwrap();
    b.add_local_sep(1, SepType::Sink, MediaType::Audio, CAPS)
        .unwrap();
    connect(&mut pair, &mut a, &mut b);

    a.discover(pair.now).unwrap();
    let deadline = a.next_deadline().expect("response deadline");
    a.handle_timeout(deadline);
    assert!(
        drain_events(&mut a)
            .iter()
            .any(|event| matches!(event, Event::Timeout { .. }))
    );
    assert_eq!(a.counters().timeouts, 1);
}

#[test]
fn security_requirement_blocks_setup_until_satisfied() {
    let config = SessionConfig {
        security: SecurityRequirements::encrypted(),
        ..SessionConfig::default()
    };
    let mut pair = Pair::new(1024);
    pair.a
        .register_psm(bt_classic_core::Psm::new(PSM).unwrap(), policy())
        .unwrap();
    pair.b
        .register_psm(bt_classic_core::Psm::new(PSM).unwrap(), policy())
        .unwrap();
    pair.pump();

    let mut a = Session::new(config).unwrap();
    let mut b = Session::new(SessionConfig::default()).unwrap();
    a.add_local_sep(1, SepType::Source, MediaType::Audio, CAPS)
        .unwrap();
    b.add_local_sep(1, SepType::Sink, MediaType::Audio, CAPS)
        .unwrap();

    assert_eq!(
        a.connect_signaling(pair.now, pair.handle),
        Err(bt_classic_a2dp::Error::InsufficientSecurity)
    );
    assert!(
        drain_events(&mut a)
            .iter()
            .any(|event| matches!(event, Event::SecurityRequired { .. }))
    );

    a.handle_core_event(
        pair.now,
        &CoreEvent::EncryptionChanged {
            handle: pair.handle,
            status: Status::SUCCESS,
            encryption: EncryptionEnabled::OnAesCcm,
            key_size: Some(16),
            security: SecurityState {
                encryption: EncryptionEnabled::OnAesCcm,
                key_size: 16,
                ..SecurityState::NONE
            },
        },
    )
    .unwrap();
    connect(&mut pair, &mut a, &mut b);
}

#[test]
fn link_disconnect_cleans_every_state() {
    let (mut pair, mut a, mut b) = setup();
    connect(&mut pair, &mut a, &mut b);
    a.discover(pair.now).unwrap();
    drive(&mut pair, &mut a, &mut b);
    a.set_configuration(pair.now, 1, 1, CAPS).unwrap();
    drive(&mut pair, &mut a, &mut b);
    a.open(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);
    a.start(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);

    a.handle_core_event(
        pair.now,
        &CoreEvent::Disconnected {
            handle: pair.handle,
            addr: BdAddr::NULL,
            reason: Status::CONNECTION_TERMINATED_BY_LOCAL_HOST,
        },
    )
    .unwrap();
    assert!(a.signaling_cid().is_none());
    assert!(a.media_cid().is_none());
    assert!(a.stream().is_none());
    assert!(a.remote_seps().is_empty());
    assert_eq!(a.local_seps()[0].state, StreamState::Idle);
    assert!(
        drain_events(&mut a)
            .iter()
            .any(|event| matches!(event, Event::Disconnected { .. }))
    );
    let _ = (&mut pair, &mut b);
}

#[test]
fn unknown_signal_gets_a_general_reject() {
    let (mut pair, mut a, mut b) = setup();
    connect(&mut pair, &mut a, &mut b);
    let signaling = a.signaling_cid().unwrap();
    // A single command with an undefined signal identifier (0x3f).
    let packet = [0x00, 0x3f];
    a.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &packet,
        },
    )
    .unwrap();
    let action = a.poll_action().expect("general reject");
    match action {
        L2capAction::Send { cid, data } => {
            assert_eq!(cid, signaling);
            // General Reject echoes the invalid Signal Identifier (§8.18).
            assert_eq!(data, &[0x01, 0x3f]);
        }
        other => panic!("unexpected action {other:?}"),
    }
    let _ = b;
}

#[test]
fn inbound_connection_is_rejected_without_a_stream() {
    let (mut pair, mut a, mut b) = setup();
    connect(&mut pair, &mut a, &mut b);
    // A second update request while no stream is expected is rejected.
    let cid = ChannelId::new(0x0099).unwrap();
    b.handle_core_event(
        pair.now,
        &CoreEvent::L2capChannelRequest {
            handle: pair.handle,
            cid,
            psm: PSM,
        },
    )
    .unwrap();
    let action = b.poll_action().expect("reject action");
    match action {
        L2capAction::Reject {
            cid: rejected,
            result,
        } => {
            assert_eq!(rejected, cid);
            assert_eq!(result, ConnectionResult::NoResourcesAvailable);
        }
        other => panic!("unexpected action {other:?}"),
    }
    let _ = &mut a;
}

#[test]
fn media_payload_is_surfaced() {
    let (mut pair, mut a, mut b) = setup();
    connect(&mut pair, &mut a, &mut b);
    a.discover(pair.now).unwrap();
    drive(&mut pair, &mut a, &mut b);
    a.get_capabilities(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);
    a.set_configuration(pair.now, 1, 1, CAPS).unwrap();
    drive(&mut pair, &mut a, &mut b);
    a.open(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);
    let media_a = a.media_cid().unwrap();
    let media_b = b.media_cid().unwrap();

    // More than the old 128-byte inspection cap: the event must report the full
    // SDU length and never present a truncated packet.
    let mut payload = [0u8; 200];
    payload[0] = 0x80;
    payload[1] = 0x60;
    pair.a.l2cap_send(media_a, &payload).unwrap();
    pair.pump();
    drive(&mut pair, &mut a, &mut b);

    let events = drain_events(&mut b);
    assert!(events.iter().any(|event| matches!(
        event,
        Event::MediaData { cid, len } if *cid == media_b && usize::from(*len) == payload.len()
    )));
}

#[test]
fn peer_close_leaves_the_media_channel_to_the_initiator() {
    let (mut pair, mut a, mut b) = setup();
    connect(&mut pair, &mut a, &mut b);
    a.discover(pair.now).unwrap();
    drive(&mut pair, &mut a, &mut b);
    a.get_capabilities(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);
    a.set_configuration(pair.now, 1, 1, CAPS).unwrap();
    drive(&mut pair, &mut a, &mut b);
    a.open(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);
    assert!(b.media_cid().is_some(), "sink media channel should be open");

    // Inject a Close command from the peer and inspect the responder's actions.
    let signaling = b.signaling_cid().unwrap();
    let packet = [0x00, 0x08, 0x04];
    b.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &packet,
        },
    )
    .unwrap();

    let mut accepted = false;
    while let Some(action) = b.poll_action() {
        match action {
            L2capAction::Send { cid, data } => {
                assert_eq!(cid, signaling);
                assert_eq!(data, &[0x02, 0x08]);
                accepted = true;
            }
            L2capAction::Disconnect { cid } => panic!(
                "the Close responder must not disconnect the transport channel (cid {cid:?})"
            ),
            _ => {}
        }
    }
    assert!(accepted, "the responder should accept the Close command");
    let _ = &mut a;
}

#[test]
fn security_control_is_rejected() {
    let (mut pair, mut a, mut b) = setup();
    connect(&mut pair, &mut a, &mut b);
    let signaling = b.signaling_cid().unwrap();
    // Command, signal 0x0b (Security Control), ACP SEID 1, one data octet.
    let packet = [0x00, 0x0b, 0x04, 0xaa];
    b.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &packet,
        },
    )
    .unwrap();
    let action = b.poll_action().expect("security control reject");
    match action {
        L2capAction::Send { cid, data } => {
            assert_eq!(cid, signaling);
            // Reject, same transaction, signal 0x0b, NOT_SUPPORTED_COMMAND.
            assert_eq!(data, &[0x03, 0x0b, 0x19]);
        }
        other => panic!("unexpected action {other:?}"),
    }
    let _ = &mut a;
}

#[test]
fn malformed_signal_is_discarded() {
    let (mut pair, mut a, mut b) = setup();
    connect(&mut pair, &mut a, &mut b);
    let signaling = b.signaling_cid().unwrap();
    // A Single packet with no signal-identifier octet is truncated.
    let packet = [0x00];
    b.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &packet,
        },
    )
    .unwrap();
    // §8.4.6: corrupted messages are discarded without a signaling response.
    assert!(b.poll_action().is_none());
    assert_eq!(b.counters().malformed_packets, 1);
    assert!(
        drain_events(&mut b)
            .iter()
            .any(|event| matches!(event, Event::ProtocolError { .. }))
    );
    let _ = &mut a;
}

#[test]
fn get_configuration_and_reconfigure() {
    let (mut pair, mut a, mut b) = setup();
    connect(&mut pair, &mut a, &mut b);
    a.discover(pair.now).unwrap();
    drive(&mut pair, &mut a, &mut b);
    a.set_configuration(pair.now, 1, 1, CAPS).unwrap();
    drive(&mut pair, &mut a, &mut b);
    a.open(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);
    assert_eq!(a.stream().unwrap().state, StreamState::Open);

    a.get_configuration(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);
    assert!(
        drain_events(&mut a)
            .iter()
            .any(|event| matches!(event, Event::CapabilitiesReceived { seid: 1 }))
    );
    assert_eq!(a.stream().unwrap().capabilities, CAPS);

    a.reconfigure(pair.now, 1, CODEC_CAPS).unwrap();
    drive(&mut pair, &mut a, &mut b);
    assert_eq!(a.stream().unwrap().state, StreamState::Open);
    assert!(
        drain_events(&mut a)
            .iter()
            .any(|event| matches!(event, Event::Configured { .. }))
    );
    assert!(
        drain_events(&mut b)
            .iter()
            .any(|event| matches!(event, Event::Configured { .. }))
    );
    // Reconfigure replaces only the application capabilities; Media Transport
    // and Delay Reporting from the original configuration remain.
    let mut expected = Vec::from(&[0x01, 0x00, 0x08, 0x00][..]);
    expected.extend_from_slice(CODEC_CAPS);
    assert_eq!(b.stream().unwrap().capabilities, expected.as_slice());
}

#[test]
fn delay_reporting_is_accepted_by_the_source() {
    let (mut pair, mut a, mut b) = setup();
    connect(&mut pair, &mut a, &mut b);
    a.discover(pair.now).unwrap();
    drive(&mut pair, &mut a, &mut b);
    a.set_configuration(pair.now, 1, 1, CAPS).unwrap();
    drive(&mut pair, &mut a, &mut b);
    a.open(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);

    let signaling = a.signaling_cid().unwrap();
    // Command, Delay Reporting, ACP SEID 1, delay 200.
    let packet = [0x00, 0x0d, 0x04, 0x00, 0xc8];
    a.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &packet,
        },
    )
    .unwrap();
    let action = a.poll_action().expect("delay reporting accept");
    match action {
        L2capAction::Send { cid, data } => {
            assert_eq!(cid, signaling);
            assert_eq!(data, &[0x02, 0x0d]);
        }
        other => panic!("unexpected action {other:?}"),
    }
    assert_eq!(a.last_delay(), 200);
    assert!(
        drain_events(&mut a)
            .iter()
            .any(|event| matches!(event, Event::DelayReported { delay: 200 }))
    );
    a.disconnect().unwrap();
    assert_eq!(a.last_delay(), 0);
    let _ = &mut b;
}

#[test]
fn delay_reporting_is_accepted_leniently_at_a_sink() {
    let (mut pair, mut a, mut b) = setup();
    connect(&mut pair, &mut a, &mut b);
    a.discover(pair.now).unwrap();
    drive(&mut pair, &mut a, &mut b);
    a.set_configuration(pair.now, 1, 1, CAPS).unwrap();
    drive(&mut pair, &mut a, &mut b);
    a.open(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);
    let _ = drain_events(&mut b);

    let signaling = b.signaling_cid().unwrap();
    let packet = [0x00, 0x0d, 0x04, 0x00, 0xc8];
    b.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &packet,
        },
    )
    .unwrap();
    // A confused peer gets an Accept instead of tearing down the stream; the
    // sink facade still never surfaces DelayReported to the application.
    match b.poll_action().expect("delay reporting accept") {
        L2capAction::Send { cid, data } => {
            assert_eq!(cid, signaling);
            assert_eq!(data, &[0x02, 0x0d]);
        }
        other => panic!("unexpected action {other:?}"),
    }
    assert_eq!(b.last_delay(), 200);
    let _ = drain_events(&mut b);
    let _ = &mut a;
}

#[test]
fn delay_reporting_is_accepted_leniently_when_not_negotiated() {
    let (mut pair, mut a, mut b) = setup();
    connect(&mut pair, &mut a, &mut b);
    a.discover(pair.now).unwrap();
    drive(&mut pair, &mut a, &mut b);
    a.set_configuration(pair.now, 1, 1, CAPS_NO_DELAY).unwrap();
    drive(&mut pair, &mut a, &mut b);
    a.open(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);

    let signaling = a.signaling_cid().unwrap();
    let packet = [0x00, 0x0d, 0x04, 0x00, 0xc8];
    a.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &packet,
        },
    )
    .unwrap();
    match a.poll_action().expect("delay reporting accept") {
        L2capAction::Send { data, .. } => assert_eq!(data, &[0x02, 0x0d]),
        other => panic!("unexpected action {other:?}"),
    }
    assert_eq!(a.last_delay(), 200);
    assert!(
        drain_events(&mut a)
            .iter()
            .any(|event| matches!(event, Event::DelayReported { delay: 200 }))
    );
    let _ = &mut b;
}

#[test]
fn delay_reporting_is_sent_by_the_sink() {
    let (mut pair, mut a, mut b) = setup();
    connect(&mut pair, &mut a, &mut b);
    a.discover(pair.now).unwrap();
    drive(&mut pair, &mut a, &mut b);
    a.set_configuration(pair.now, 1, 1, CAPS).unwrap();
    drive(&mut pair, &mut a, &mut b);
    a.open(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);
    assert_eq!(a.report_delay(pair.now, 99), Err(Error::UnexpectedState));

    b.report_delay(pair.now, 250).unwrap();
    assert_eq!(b.report_delay(pair.now, 251), Err(Error::WouldBlock));
    drive(&mut pair, &mut a, &mut b);
    assert_eq!(a.last_delay(), 250);
    assert!(
        drain_events(&mut a)
            .iter()
            .any(|event| matches!(event, Event::DelayReported { delay: 250 }))
    );
    assert!(
        drain_events(&mut b)
            .iter()
            .any(|event| matches!(event, Event::DelayReportAccepted { delay: 250 }))
    );
}

#[test]
fn sink_configures_delay_reporting_when_offered_by_the_source() {
    let (mut pair, mut a, mut b) = setup();
    connect(&mut pair, &mut a, &mut b);
    a.discover(pair.now).unwrap();
    drive(&mut pair, &mut a, &mut b);
    b.discover(pair.now).unwrap();
    drive(&mut pair, &mut a, &mut b);
    b.get_all_capabilities(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);
    assert!(b.remote_sep(1).unwrap().contains_category(0x08));

    a.set_configuration(pair.now, 1, 1, CAPS_NO_DELAY).unwrap();
    drive(&mut pair, &mut a, &mut b);
    assert!(a.stream().is_none());
    assert!(b.stream().is_none());
    let events = drain_events(&mut a);
    assert!(events.iter().any(|event| matches!(
        event,
        Event::Rejected {
            signal: SignalId::SetConfiguration,
            error: ProtocolError::UnsupportedConfiguration,
            detail: Some(RejectDetail::ServiceCategory(0x08)),
        }
    )));
}

#[test]
fn delay_reporting_requires_the_negotiated_capability() {
    let (mut pair, mut a, mut b) = setup();
    connect(&mut pair, &mut a, &mut b);
    a.discover(pair.now).unwrap();
    drive(&mut pair, &mut a, &mut b);
    a.set_configuration(pair.now, 1, 1, CAPS_NO_DELAY).unwrap();
    drive(&mut pair, &mut a, &mut b);
    a.open(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);

    assert_eq!(
        b.report_delay(pair.now, 250),
        Err(Error::DelayNotNegotiated)
    );
}

#[test]
fn abort_tears_down_both_sides() {
    let (mut pair, mut a, mut b) = setup();
    connect(&mut pair, &mut a, &mut b);
    a.discover(pair.now).unwrap();
    drive(&mut pair, &mut a, &mut b);
    a.set_configuration(pair.now, 1, 1, CAPS).unwrap();
    drive(&mut pair, &mut a, &mut b);
    a.open(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);
    a.start(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);
    assert_eq!(a.stream().unwrap().state, StreamState::Streaming);
    let _ = drain_events(&mut a);

    a.abort(pair.now, 1).unwrap();
    // Abort is transactional: it stays in ABORTING until the response arrives.
    assert_eq!(a.stream().unwrap().state, StreamState::Aborting);
    assert_eq!(a.local_seps()[0].state, StreamState::Aborting);
    assert!(a.media_cid().is_some());
    drive(&mut pair, &mut a, &mut b);
    assert!(a.stream().is_none());
    assert!(b.stream().is_none());
    assert!(a.media_cid().is_none());
    assert!(b.media_cid().is_none());
    assert_eq!(a.local_seps()[0].state, StreamState::Idle);
    assert_eq!(b.local_seps()[0].state, StreamState::Idle);
    assert!(
        drain_events(&mut a)
            .iter()
            .any(|event| matches!(event, Event::Aborted { .. }))
    );
}

#[test]
fn abort_in_idle_is_acknowledged_and_invalid_seid_is_ignored() {
    let (mut pair, mut a, mut b) = setup();
    connect(&mut pair, &mut a, &mut b);
    let signaling = b.signaling_cid().unwrap();
    // Transaction 2, Command, Abort, ACP SEID 1 (valid local SEP).
    let valid = [0x20, SignalId::Abort.as_raw(), 0x04];
    b.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &valid,
        },
    )
    .unwrap();
    match b.poll_action().expect("abort response") {
        L2capAction::Send { cid, data } => {
            assert_eq!(cid, signaling);
            assert_eq!(data, &[0x22, SignalId::Abort.as_raw()]);
        }
        other => panic!("unexpected action {other:?}"),
    }
    assert!(b.stream().is_none());

    // SEID 2 does not exist on b, so no response shall be sent (§8.16.2).
    let invalid = [0x30, SignalId::Abort.as_raw(), 0x08];
    b.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &invalid,
        },
    )
    .unwrap();
    assert!(b.poll_action().is_none());
    let _ = &mut a;
}

#[test]
fn inbound_abort_cancels_pending_transaction_and_late_response() {
    let (mut pair, mut a, mut b) = setup();
    open_stream(&mut pair, &mut a, &mut b);
    let signaling = a.signaling_cid().unwrap();

    // Leave a Start transaction outstanding and its Send action unsent.
    a.start(pair.now, 1).unwrap();
    assert!(a.next_deadline().is_some());

    // Peer aborts the stream (transaction 5, Abort, local SEID 1).
    let abort = [0x50, SignalId::Abort.as_raw(), 0x04];
    a.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &abort,
        },
    )
    .unwrap();

    // The stale Start command is flushed and the Abort Response is sent.
    match a.poll_action().expect("abort response") {
        L2capAction::Send { cid, data } => {
            assert_eq!(cid, signaling);
            assert_eq!(data, &[0x52, SignalId::Abort.as_raw()]);
        }
        other => panic!("unexpected action {other:?}"),
    }
    assert!(a.next_deadline().is_none());
    assert!(a.stream().is_none());
    assert_eq!(a.local_seps()[0].state, StreamState::Idle);
    assert!(
        drain_events(&mut a)
            .iter()
            .any(|event| matches!(event, Event::Aborted { .. }))
    );

    // A late Start response after the abort is discarded, not a protocol error.
    let late = [0x32, SignalId::Start.as_raw()];
    a.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &late,
        },
    )
    .unwrap();
    assert!(
        !drain_events(&mut a)
            .iter()
            .any(|event| matches!(event, Event::ProtocolError { .. }))
    );
    let _ = &mut b;
}

#[test]
fn outbound_abort_waits_for_the_abort_response() {
    let (mut pair, mut a, mut b) = setup();
    open_stream(&mut pair, &mut a, &mut b);
    let signaling = a.signaling_cid().unwrap();

    a.abort(pair.now, 1).unwrap();
    assert_eq!(a.stream().unwrap().state, StreamState::Aborting);
    assert_eq!(a.local_seps()[0].state, StreamState::Aborting);
    let transaction = match a.poll_action().expect("abort command") {
        L2capAction::Send { cid, data } => {
            assert_eq!(cid, signaling);
            assert_eq!(data[1..], [SignalId::Abort.as_raw(), 0x04]);
            assert_eq!(data[0] & 0x0f, 0x00);
            data[0] >> 4
        }
        other => panic!("unexpected action {other:?}"),
    };
    // The timeout is armed for the Abort transaction.
    assert!(a.next_deadline().is_some());

    let response = [(transaction << 4) | 0x02, SignalId::Abort.as_raw()];
    a.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &response,
        },
    )
    .unwrap();
    assert!(a.stream().is_none());
    assert!(a.media_cid().is_none());
    assert_eq!(a.local_seps()[0].state, StreamState::Idle);
    assert!(
        drain_events(&mut a)
            .iter()
            .any(|event| matches!(event, Event::Aborted { .. }))
    );
    let _ = &mut b;
}

#[test]
fn commands_that_cross_settle_on_both_sides() {
    let (mut pair, mut a, mut b) = setup();
    open_stream(&mut pair, &mut a, &mut b);
    let started = Event::Started {
        local_seid: 1,
        remote_seid: 1,
    };
    let suspended = Event::Suspended {
        local_seid: 1,
        remote_seid: 1,
    };

    // Each side sends its command before it reads the peer's.
    a.start(pair.now, 1).unwrap();
    b.start(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);
    for session in [&mut a, &mut b] {
        assert_eq!(session.stream().unwrap().state, StreamState::Streaming);
        assert_eq!(drain_events(session), [started]);
    }

    a.suspend(pair.now, 1).unwrap();
    b.suspend(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);
    for session in [&mut a, &mut b] {
        assert_eq!(session.stream().unwrap().state, StreamState::Open);
        assert_eq!(drain_events(session), [suspended]);
    }

    a.close(pair.now, 1).unwrap();
    b.close(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);
    for session in [&mut a, &mut b] {
        assert!(session.stream().is_none());
        assert!(session.media_cid().is_none());
        assert!(session.signaling_cid().is_some());
        assert!(
            !drain_events(session)
                .iter()
                .any(|event| matches!(event, Event::Rejected { .. } | Event::ProtocolError { .. }))
        );
    }
}

#[test]
fn close_enters_closing_and_rejects_start() {
    let (mut pair, mut a, mut b) = setup();
    open_stream(&mut pair, &mut a, &mut b);
    let signaling = a.signaling_cid().unwrap();

    a.close(pair.now, 1).unwrap();
    assert_eq!(a.stream().unwrap().state, StreamState::Closing);
    assert_eq!(a.local_seps()[0].state, StreamState::Closing);
    // Consume the Close command and free the signaling channel for replies.
    assert!(matches!(a.poll_action(), Some(L2capAction::Send { .. })));
    a.handle_core_event(pair.now, &CoreEvent::L2capTxReady { cid: signaling })
        .unwrap();

    // Start is invalid while CLOSING.
    let start = [0x40, SignalId::Start.as_raw(), 0x04];
    a.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &start,
        },
    )
    .unwrap();
    match a.poll_action().expect("reject") {
        L2capAction::Send { data, .. } => {
            assert_eq!(
                data,
                &[
                    0x43,
                    SignalId::Start.as_raw(),
                    0x04,
                    ProtocolError::BadState.as_raw()
                ]
            );
        }
        other => panic!("unexpected action {other:?}"),
    }
    let _ = &mut b;
}

#[test]
fn general_reject_is_reported_as_a_rejection() {
    let (mut pair, mut a, mut b) = setup();
    open_stream(&mut pair, &mut a, &mut b);
    let signaling = a.signaling_cid().unwrap();

    a.start(pair.now, 1).unwrap();
    let transaction = match a.poll_action().expect("start command") {
        L2capAction::Send { data, .. } => data[0] >> 4,
        other => panic!("unexpected action {other:?}"),
    };
    // General Reject echoes the invalid Signal Identifier (Start).
    let packet = [(transaction << 4) | 0x01, SignalId::Start.as_raw()];
    a.handle_core_event(
        pair.now,
        &CoreEvent::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &packet,
        },
    )
    .unwrap();
    assert!(drain_events(&mut a).iter().any(|event| matches!(
        event,
        Event::Rejected {
            signal: SignalId::Start,
            error: ProtocolError::NotSupportedCommand,
            detail: None,
        }
    )));
    assert_eq!(a.stream().unwrap().state, StreamState::Open);
    let _ = &mut b;
}

#[test]
fn disconnect_resets_every_state() {
    #[derive(Clone, Copy)]
    enum Stage {
        Signaling,
        Configured,
        Open,
        Streaming,
    }

    for stage in [
        Stage::Signaling,
        Stage::Configured,
        Stage::Open,
        Stage::Streaming,
    ] {
        let (mut pair, mut a, mut b) = setup();
        connect(&mut pair, &mut a, &mut b);
        if !matches!(stage, Stage::Signaling) {
            a.discover(pair.now).unwrap();
            drive(&mut pair, &mut a, &mut b);
            a.set_configuration(pair.now, 1, 1, CAPS).unwrap();
            drive(&mut pair, &mut a, &mut b);
        }
        if matches!(stage, Stage::Open | Stage::Streaming) {
            a.open(pair.now, 1).unwrap();
            drive(&mut pair, &mut a, &mut b);
        }
        if matches!(stage, Stage::Streaming) {
            a.start(pair.now, 1).unwrap();
            drive(&mut pair, &mut a, &mut b);
        }

        a.handle_core_event(
            pair.now,
            &CoreEvent::Disconnected {
                handle: pair.handle,
                addr: BdAddr::NULL,
                reason: Status::CONNECTION_TERMINATED_BY_LOCAL_HOST,
            },
        )
        .unwrap();
        assert!(a.signaling_cid().is_none());
        assert!(a.media_cid().is_none());
        assert!(a.stream().is_none());
        assert!(a.remote_seps().is_empty());
        assert_eq!(a.local_seps()[0].state, StreamState::Idle);
        assert!(
            drain_events(&mut a)
                .iter()
                .any(|event| matches!(event, Event::Disconnected { .. }))
        );
        let _ = &mut b;
    }
}

#[test]
fn first_media_packet_must_be_rtp() {
    let (mut pair, mut a, mut b) = setup();
    connect(&mut pair, &mut a, &mut b);
    a.discover(pair.now).unwrap();
    drive(&mut pair, &mut a, &mut b);
    a.set_configuration(pair.now, 1, 1, CAPS).unwrap();
    drive(&mut pair, &mut a, &mut b);
    a.open(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);
    let media_a = a.media_cid().unwrap();

    // An AVDTP-style first octet (RTP version 0) on the media channel is a role
    // mismatch and closes the transport channel.
    pair.a.l2cap_send(media_a, &[0x00, 0x18, 0x04]).unwrap();
    pair.pump();
    drive(&mut pair, &mut a, &mut b);

    assert!(
        drain_events(&mut b)
            .iter()
            .any(|event| matches!(event, Event::ProtocolError { .. }))
    );
    assert!(b.media_cid().is_none());
    assert!(b.stream().is_none());
}

#[test]
fn audio_seids_are_allocated_lowest_first() {
    let mut session = Session::new(SessionConfig::default()).unwrap();
    assert_eq!(session.add_audio_sep(SepType::Source, CAPS).unwrap(), 1);
    assert_eq!(session.add_audio_sep(SepType::Sink, CAPS).unwrap(), 2);
    session
        .add_local_sep(4, SepType::Source, MediaType::Audio, CAPS)
        .unwrap();
    assert_eq!(session.allocate_seid(), Some(3));
    assert_eq!(session.add_audio_sep(SepType::Source, CAPS).unwrap(), 3);
    assert_eq!(session.allocate_seid(), Some(5));
}

fn send_inbound_command(
    session: &mut Session,
    pair: &Pair,
    transaction: u8,
    signal: SignalId,
    body: &[u8],
) {
    let signaling = session.signaling_cid().unwrap();
    let mut packet = Vec::with_capacity(2 + body.len());
    packet.push(transaction << 4);
    packet.push(signal.as_raw());
    packet.extend_from_slice(body);
    session
        .handle_core_event(
            pair.now,
            &CoreEvent::L2capData {
                handle: pair.handle,
                cid: signaling,
                data: &packet,
            },
        )
        .unwrap();
}

fn expect_reject(session: &mut Session, expected: &[u8]) {
    match session.poll_action().expect("reject response") {
        L2capAction::Send { data, .. } => assert_eq!(data, expected),
        other => panic!("unexpected action {other:?}"),
    }
}

#[test]
fn inbound_reconfigure_rejects_transport_service_categories() {
    let (mut pair, mut a, mut b) = setup();
    open_stream(&mut pair, &mut a, &mut b);
    // Media Transport is not an application capability.
    send_inbound_command(&mut b, &pair, 7, SignalId::Reconfigure, &[0x04, 0x01, 0x00]);
    expect_reject(&mut b, &[0x73, SignalId::Reconfigure.as_raw(), 0x01, 0x1A]);
    assert_eq!(b.stream().unwrap().state, StreamState::Open);
    assert_eq!(b.stream().unwrap().capabilities, CAPS);
    let _ = &mut a;
}

#[test]
fn inbound_set_configuration_rejects_unsupported_capability_categories() {
    let (mut pair, mut a, mut b) = setup();
    connect(&mut pair, &mut a, &mut b);
    // Media Transport with a non-zero payload.
    send_inbound_command(
        &mut b,
        &pair,
        6,
        SignalId::SetConfiguration,
        &[0x04, 0x08, 0x01, 0x01, 0xaa],
    );
    expect_reject(
        &mut b,
        &[0x63, SignalId::SetConfiguration.as_raw(), 0x01, 0x23],
    );
    assert!(b.stream().is_none());
    assert_eq!(b.local_seps()[0].state, StreamState::Idle);
    let signaling = b.signaling_cid().unwrap();
    b.handle_core_event(pair.now, &CoreEvent::L2capTxReady { cid: signaling })
        .unwrap();

    // An undefined service category.
    send_inbound_command(
        &mut b,
        &pair,
        7,
        SignalId::SetConfiguration,
        &[0x04, 0x08, 0x09, 0x00],
    );
    expect_reject(
        &mut b,
        &[0x73, SignalId::SetConfiguration.as_raw(), 0x09, 0x17],
    );
    b.handle_core_event(pair.now, &CoreEvent::L2capTxReady { cid: signaling })
        .unwrap();

    // Reporting is an optional transport service this stack does not run.
    send_inbound_command(
        &mut b,
        &pair,
        8,
        SignalId::SetConfiguration,
        &[0x04, 0x08, 0x01, 0x00, 0x02, 0x00],
    );
    expect_reject(
        &mut b,
        &[0x83, SignalId::SetConfiguration.as_raw(), 0x02, 0x29],
    );
    let _ = &mut a;
}

fn reject_with_codec_error(
    _local: &[u8],
    _requested: &[u8],
    _reconfigure: bool,
) -> Result<(), CapabilityRejection> {
    Err(CapabilityRejection::new(
        0x07,
        ProtocolError::CodecSpecific(0xC2),
    ))
}

#[test]
fn capability_validator_rejection_is_sent_before_state_changes() {
    let (mut pair, mut a, mut b) = setup();
    connect(&mut pair, &mut a, &mut b);
    b.set_capability_validator(reject_with_codec_error);
    let mut body = Vec::from(&[0x04, 0x08][..]);
    body.extend_from_slice(CAPS);
    send_inbound_command(&mut b, &pair, 9, SignalId::SetConfiguration, &body);
    expect_reject(
        &mut b,
        &[0x93, SignalId::SetConfiguration.as_raw(), 0x07, 0xC2],
    );
    assert!(b.stream().is_none());
    assert_eq!(b.local_seps()[0].state, StreamState::Idle);
    let _ = &mut a;
}

#[test]
fn outbound_reconfigure_rejects_transport_capabilities() {
    let (mut pair, mut a, mut b) = setup();
    open_stream(&mut pair, &mut a, &mut b);
    assert_eq!(
        a.reconfigure(pair.now, 1, &[0x01, 0x00]),
        Err(Error::InvalidParameter)
    );
    assert!(a.poll_action().is_none());
    let _ = &mut b;
}
