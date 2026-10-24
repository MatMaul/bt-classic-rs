//! Two-stack AVDTP signaling, stream setup, and media-channel tests.

mod support;

use bt_classic_a2dp::Error;
use bt_classic_a2dp::avdtp::{
    Action, Event, Input, MediaType, SepType, Session, SessionConfig, StreamState,
};
use bt_classic_core::{
    ChannelId, ConnHandle, ConnectionResult, DefaultStack, ErtmParams, Event as CoreEvent,
    L2capModeMask, PsmPolicy, SecurityRequirements, SecurityState, Status,
};

use support::stack::Pair;

const PSM: u16 = 0x0019;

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

#[derive(Debug)]
enum Forwarded {
    Request {
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
    },
    Opened {
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        mtu: u16,
    },
    Data {
        handle: ConnHandle,
        cid: ChannelId,
        data: Vec<u8>,
    },
    Closed {
        handle: ConnHandle,
        cid: ChannelId,
        reason: Status,
    },
    TxReady {
        cid: ChannelId,
    },
    SecurityRequired {
        handle: ConnHandle,
        requirements: SecurityRequirements,
    },
    Disconnected {
        handle: ConnHandle,
        reason: Status,
    },
}

fn drain_core(stack: &mut DefaultStack) -> Vec<Forwarded> {
    let mut forwarded = Vec::new();
    while let Some(event) = stack.poll_event() {
        match event {
            CoreEvent::L2capChannelRequest { handle, cid, psm } => {
                forwarded.push(Forwarded::Request { handle, cid, psm });
            }
            CoreEvent::L2capChannelOpened {
                handle,
                cid,
                psm,
                mtu,
                ..
            } => forwarded.push(Forwarded::Opened {
                handle,
                cid,
                psm,
                mtu,
            }),
            CoreEvent::L2capData { handle, cid, data } => forwarded.push(Forwarded::Data {
                handle,
                cid,
                data: data.to_vec(),
            }),
            CoreEvent::L2capChannelClosed {
                handle,
                cid,
                reason,
            } => forwarded.push(Forwarded::Closed {
                handle,
                cid,
                reason,
            }),
            CoreEvent::L2capTxReady { cid } => forwarded.push(Forwarded::TxReady { cid }),
            CoreEvent::SecurityRequired {
                handle,
                psm: _,
                requirements,
            } => forwarded.push(Forwarded::SecurityRequired {
                handle,
                requirements,
            }),
            CoreEvent::Disconnected {
                handle,
                addr: _,
                reason,
            } => forwarded.push(Forwarded::Disconnected { handle, reason }),
            _ => {}
        }
    }
    forwarded
}

fn forward(session: &mut Session, now: bt_classic_core::Instant, event: &Forwarded) -> bool {
    let result = match event {
        Forwarded::Request { handle, cid, psm } => session.handle_core_event(
            now,
            Input::L2capChannelRequest {
                handle: *handle,
                cid: *cid,
                psm: *psm,
            },
        ),
        Forwarded::Opened {
            handle,
            cid,
            psm,
            mtu,
        } => session.handle_core_event(
            now,
            Input::L2capChannelOpened {
                handle: *handle,
                cid: *cid,
                psm: *psm,
                mtu: *mtu,
            },
        ),
        Forwarded::Data { handle, cid, data } => session.handle_core_event(
            now,
            Input::L2capData {
                handle: *handle,
                cid: *cid,
                data,
            },
        ),
        Forwarded::Closed {
            handle,
            cid,
            reason,
        } => session.handle_core_event(
            now,
            Input::L2capChannelClosed {
                handle: *handle,
                cid: *cid,
                reason: *reason,
            },
        ),
        Forwarded::TxReady { cid } => {
            session.handle_core_event(now, Input::L2capTxReady { cid: *cid })
        }
        Forwarded::SecurityRequired {
            handle,
            requirements,
        } => session.handle_core_event(
            now,
            Input::SecurityRequired {
                handle: *handle,
                requirements: *requirements,
            },
        ),
        Forwarded::Disconnected { handle, reason } => session.handle_core_event(
            now,
            Input::Disconnected {
                handle: *handle,
                reason: *reason,
            },
        ),
    };
    result.is_ok()
}

fn apply(
    stack: &mut DefaultStack,
    now: bt_classic_core::Instant,
    action: Action<'_>,
    retry: &mut Vec<(ChannelId, Vec<u8>)>,
) -> bool {
    match action {
        Action::L2capConnect {
            handle,
            psm,
            params,
        } => {
            stack
                .l2cap_connect_with_params(now, handle, psm, params)
                .expect("outbound L2CAP connect");
        }
        Action::L2capAccept { cid, params } => {
            stack
                .l2cap_accept_with_params(cid, params)
                .expect("inbound L2CAP accept");
        }
        Action::L2capReject { cid, result } => {
            stack
                .l2cap_reject(cid, result)
                .expect("inbound L2CAP reject");
        }
        Action::L2capSend { cid, data } => {
            if stack.l2cap_send(cid, data) == Err(bt_classic_core::Error::WouldBlock) {
                retry.push((cid, data.to_vec()));
            }
        }
        Action::L2capDisconnect { cid } => {
            let _ = stack.l2cap_disconnect(cid);
        }
    }
    true
}

/// Drives both stacks and sessions until all queued work settles.
fn drive(pair: &mut Pair, a: &mut Session, b: &mut Session) {
    let mut retry_a: Vec<(ChannelId, Vec<u8>)> = Vec::new();
    let mut retry_b: Vec<(ChannelId, Vec<u8>)> = Vec::new();

    for _ in 0..512 {
        let mut progressed = false;

        for event in drain_core(&mut pair.a) {
            progressed |= forward(a, pair.now, &event);
        }
        for event in drain_core(&mut pair.b) {
            progressed |= forward(b, pair.now, &event);
        }

        retry_a.retain(|(cid, data)| {
            if pair.a.l2cap_send(*cid, data) == Err(bt_classic_core::Error::WouldBlock) {
                true
            } else {
                progressed = true;
                false
            }
        });
        retry_b.retain(|(cid, data)| {
            if pair.b.l2cap_send(*cid, data) == Err(bt_classic_core::Error::WouldBlock) {
                true
            } else {
                progressed = true;
                false
            }
        });

        while let Some(action) = a.poll_action() {
            progressed |= apply(&mut pair.a, pair.now, action, &mut retry_a);
        }
        while let Some(action) = b.poll_action() {
            progressed |= apply(&mut pair.b, pair.now, action, &mut retry_b);
        }

        pair.pump();

        if !progressed && retry_a.is_empty() && retry_b.is_empty() {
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

fn policy() -> PsmPolicy {
    PsmPolicy::manual(672)
        .with_accept_modes(L2capModeMask::BASIC.union(L2capModeMask::ENHANCED_RETRANSMISSION))
        .with_ertm(ErtmParams::default())
}

fn setup() -> (Pair, Session, Session) {
    let mut pair = Pair::new(1024);
    pair.a.register_psm(PSM, policy()).unwrap();
    pair.b.register_psm(PSM, policy()).unwrap();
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
    assert!(
        events
            .iter()
            .any(|event| matches!(event, Event::DiscoveryComplete { count: 1 }))
    );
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
    pair.a.register_psm(PSM, policy()).unwrap();
    pair.b.register_psm(PSM, policy()).unwrap();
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
    pair.a.register_psm(PSM, policy()).unwrap();
    pair.b.register_psm(PSM, policy()).unwrap();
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
fn wrong_transaction_label_is_reported() {
    let (mut pair, mut a, mut b) = setup();
    connect(&mut pair, &mut a, &mut b);
    a.discover(pair.now).unwrap();
    // Consume the serialized Discover command from the session.
    let signaling = a.signaling_cid().unwrap();
    let action = a.poll_action().expect("discover command");
    assert!(matches!(action, Action::L2capSend { cid, .. } if cid == signaling));
    // Inject a response with the wrong transaction label directly.
    let packet = [0x12, 0x01, 0x04, 0x00];
    a.handle_core_event(
        pair.now,
        Input::L2capData {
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
        response_timeout: bt_classic_core::Duration::from_millis(10),
        ..SessionConfig::default()
    };
    let mut pair = Pair::new(1024);
    pair.a.register_psm(PSM, policy()).unwrap();
    pair.b.register_psm(PSM, policy()).unwrap();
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
    pair.a.register_psm(PSM, policy()).unwrap();
    pair.b.register_psm(PSM, policy()).unwrap();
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
        Input::SecurityState {
            handle: pair.handle,
            state: SecurityState {
                encrypted: true,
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
        Input::Disconnected {
            handle: pair.handle,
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
        Input::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &packet,
        },
    )
    .unwrap();
    let action = a.poll_action().expect("general reject");
    match action {
        Action::L2capSend { cid, data } => {
            assert_eq!(cid, signaling);
            assert_eq!(data, &[0x01, 0x19]);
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
        Input::L2capChannelRequest {
            handle: pair.handle,
            cid,
            psm: PSM,
        },
    )
    .unwrap();
    let action = b.poll_action().expect("reject action");
    match action {
        Action::L2capReject {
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

    pair.a
        .l2cap_send(media_a, &[0x80, 0x60, 0x00, 0x01])
        .unwrap();
    pair.pump();
    drive(&mut pair, &mut a, &mut b);

    let events = drain_events(&mut b);
    assert!(
        events
            .iter()
            .any(|event| matches!(event, Event::MediaData { .. }))
    );
    assert_eq!(b.media_rx(), &[0x80, 0x60, 0x00, 0x01]);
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
        Input::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &packet,
        },
    )
    .unwrap();

    let mut accepted = false;
    while let Some(action) = b.poll_action() {
        match action {
            Action::L2capSend { cid, data } => {
                assert_eq!(cid, signaling);
                assert_eq!(data, &[0x02, 0x08]);
                accepted = true;
            }
            Action::L2capDisconnect { cid } => panic!(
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
        Input::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &packet,
        },
    )
    .unwrap();
    let action = b.poll_action().expect("security control reject");
    match action {
        Action::L2capSend { cid, data } => {
            assert_eq!(cid, signaling);
            // Reject, same transaction, signal 0x0b, NOT_SUPPORTED_COMMAND.
            assert_eq!(data, &[0x03, 0x0b, 0x19]);
        }
        other => panic!("unexpected action {other:?}"),
    }
    let _ = &mut a;
}

#[test]
fn malformed_signal_gets_a_general_reject() {
    let (mut pair, mut a, mut b) = setup();
    connect(&mut pair, &mut a, &mut b);
    let signaling = b.signaling_cid().unwrap();
    // Reserved bits are set in the signal-identifier octet.
    let packet = [0x00, 0xc1];
    b.handle_core_event(
        pair.now,
        Input::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &packet,
        },
    )
    .unwrap();
    let action = b.poll_action().expect("general reject");
    match action {
        Action::L2capSend { cid, data } => {
            assert_eq!(cid, signaling);
            assert_eq!(data, &[0x01, 0x01]);
        }
        other => panic!("unexpected action {other:?}"),
    }
    assert_eq!(b.counters().malformed_packets, 1);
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

    a.reconfigure(pair.now, 1, CAPS).unwrap();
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
    assert_eq!(b.stream().unwrap().capabilities, CAPS);
}

#[test]
fn delay_reporting_is_accepted() {
    let (mut pair, mut a, mut b) = setup();
    connect(&mut pair, &mut a, &mut b);
    a.discover(pair.now).unwrap();
    drive(&mut pair, &mut a, &mut b);
    a.set_configuration(pair.now, 1, 1, CAPS).unwrap();
    drive(&mut pair, &mut a, &mut b);
    a.open(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);

    let signaling = b.signaling_cid().unwrap();
    // Command, Delay Reporting, ACP SEID 1, delay 200.
    let packet = [0x00, 0x0d, 0x04, 0x00, 0xc8];
    b.handle_core_event(
        pair.now,
        Input::L2capData {
            handle: pair.handle,
            cid: signaling,
            data: &packet,
        },
    )
    .unwrap();
    let action = b.poll_action().expect("delay reporting accept");
    match action {
        Action::L2capSend { cid, data } => {
            assert_eq!(cid, signaling);
            assert_eq!(data, &[0x02, 0x0d]);
        }
        other => panic!("unexpected action {other:?}"),
    }
    assert_eq!(b.last_delay(), 200);
    assert!(
        drain_events(&mut b)
            .iter()
            .any(|event| matches!(event, Event::DelayReported { delay: 200 }))
    );
    let _ = &mut a;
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

    b.report_delay(pair.now, 250).unwrap();
    assert_eq!(b.report_delay(pair.now, 251), Err(Error::WouldBlock));
    drive(&mut pair, &mut a, &mut b);
    assert_eq!(a.last_delay(), 250);
    assert!(
        drain_events(&mut a)
            .iter()
            .any(|event| matches!(event, Event::DelayReported { delay: 250 }))
    );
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

    assert_eq!(b.report_delay(pair.now, 250), Err(Error::Unsupported));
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

    a.abort(pair.now, 1).unwrap();
    drive(&mut pair, &mut a, &mut b);
    assert!(a.stream().is_none());
    assert!(b.stream().is_none());
    assert!(a.media_cid().is_none());
    assert!(b.media_cid().is_none());
    assert_eq!(a.local_seps()[0].state, StreamState::Idle);
    assert_eq!(b.local_seps()[0].state, StreamState::Idle);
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
            Input::Disconnected {
                handle: pair.handle,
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
