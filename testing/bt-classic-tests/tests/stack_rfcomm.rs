//! RFCOMM integration tests: two-stack session setup, credit-controlled data
//! exchange, small ACL and peer L2CAP MTUs, link loss, teardown, malformed
//! input, and SDP server-channel records.

mod support;

use bt_classic_core::{
    Attribute, ChannelDirection, ChannelId, DefaultHost, Event, HostConfig, L2capChannelParams,
    PsmPolicy, SdpConfig, ServiceRecord, ServiceSet, Value, sdp_services_from_records,
};
use bt_classic_rfcomm::{
    PSM, RfcommConfig, RfcommEvent, RfcommSession, ServerChannel,
    sdp::{l2cap_protocol, rfcomm_protocol, server_channel_from_record},
};
use bt_classic_tests::support::{
    pending::PendingL2cap, record::drain_core, rfcomm as shared_rfcomm,
};
use bt_core::{ConnHandle, Duration, Instant, Status, well_known};
use support::fake_controller::FakeController;
use support::stack::{Pair, initialized_with};

type Session = RfcommSession<8, 1024, 1024, 16>;

fn channel(raw: u8) -> ServerChannel {
    ServerChannel::new(raw).unwrap()
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum AppEvent {
    Connected,
    Incoming(u8),
    Opened(u8),
    Data(u8, Vec<u8>),
    Closed(u8, Status),
    Credit(u8, u8),
}

fn config() -> RfcommConfig {
    RfcommConfig {
        l2cap_params: L2capChannelParams::basic(672),
        max_frame_size: 127,
        initial_credits: 7,
        response_timeout: Duration::from_secs(5),
        max_retries: 3,
        auto_accept: false,
    }
}

fn config_with_l2cap_mtu(l2cap_mtu: u16) -> RfcommConfig {
    RfcommConfig {
        l2cap_params: L2capChannelParams::basic(l2cap_mtu),
        max_frame_size: 127.min(l2cap_mtu.saturating_sub(5)),
        ..config()
    }
}

/// Delivers queued session actions to `stack`.
fn service_actions(
    session: &mut Session,
    stack: &mut DefaultHost,
    now: Instant,
    pending: &mut PendingL2cap,
) {
    pending.retry(stack, now).unwrap();
    while let Some(action) = session.poll_action() {
        shared_rfcomm::apply_action(stack, now, action, pending).unwrap();
    }
}

/// Forwards the core events relevant to RFCOMM into the session and collects
/// the resulting application events.
fn service_core_events(
    stack: &mut DefaultHost,
    session: &mut Session,
    now: Instant,
    events: &mut Vec<AppEvent>,
) {
    for record in drain_core(stack) {
        if let Some(input) = shared_rfcomm::input(&record) {
            session.handle_core_event(now, &input).unwrap();
        }
    }

    while let Some(event) = session.poll_event() {
        match event {
            RfcommEvent::Connected { .. } => events.push(AppEvent::Connected),
            RfcommEvent::Incoming { dlci, .. } => events.push(AppEvent::Incoming(dlci)),
            RfcommEvent::ChannelOpened { dlci, .. } => events.push(AppEvent::Opened(dlci)),
            RfcommEvent::Data { dlci, data, .. } => {
                events.push(AppEvent::Data(dlci, data.to_vec()))
            }
            RfcommEvent::Closed { dlci, reason, .. } => events.push(AppEvent::Closed(dlci, reason)),
            RfcommEvent::Credit { dlci, credits, .. } => {
                events.push(AppEvent::Credit(dlci, credits))
            }
            RfcommEvent::Error(error) => panic!("unexpected RFCOMM error: {error:?}"),
        }
    }
}

fn accept_incoming(session: &mut Session, events: &[AppEvent], now: Instant) {
    for event in events {
        if let AppEvent::Incoming(dlci) = event {
            session.accept(now, *dlci).unwrap();
        }
    }
}

fn received_bytes(events: &[AppEvent]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for event in events {
        if let AppEvent::Data(_, data) = event {
            bytes.extend_from_slice(data);
        }
    }
    bytes
}

#[test]
fn two_stacks_open_exchange_credit_controlled_data_and_close() {
    run_two_stack_session(672, 672);
}

#[test]
fn two_stacks_exchange_data_over_small_acl_fragments() {
    run_two_stack_session(48, 672);
}

#[test]
fn two_stacks_exchange_data_with_a_small_peer_l2cap_mtu() {
    run_two_stack_session(672, 96);
}

#[test]
fn link_loss_closes_the_session_and_channels() {
    let mut pair = Pair::new(672);
    pair.a
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::manual(672),
        )
        .unwrap();
    pair.b
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::manual(672),
        )
        .unwrap();

    let mut a = Session::new(config()).unwrap();
    let mut b = Session::new(config()).unwrap();
    let handle = pair.handle;
    let now = pair.now;
    b.listen(now, handle, channel(3)).unwrap();
    a.connect(now, handle, channel(3)).unwrap();

    let mut pending_a = PendingL2cap::default();
    let mut pending_b = PendingL2cap::default();
    let mut events_a: Vec<AppEvent> = Vec::new();
    let mut events_b: Vec<AppEvent> = Vec::new();

    let (dlci_a, _) = open_sessions(
        &mut pair,
        &mut a,
        &mut b,
        &mut pending_a,
        &mut pending_b,
        &mut events_a,
        &mut events_b,
    );

    let now = pair.now;
    pair.ca.disconnection_complete(
        &mut pair.a,
        now,
        Status::SUCCESS,
        handle,
        Status::REMOTE_USER_TERMINATED_CONNECTION,
    );
    service_core_events(&mut pair.a, &mut a, now, &mut events_a);

    assert!(
        events_a.contains(&AppEvent::Closed(
            dlci_a,
            Status::REMOTE_USER_TERMINATED_CONNECTION
        )),
        "the data channel did not report the link loss: {events_a:?}"
    );
    assert!(
        events_a.contains(&AppEvent::Closed(
            0,
            Status::REMOTE_USER_TERMINATED_CONNECTION
        )),
        "the multiplexer did not report the link loss: {events_a:?}"
    );
    assert!(
        a.next_deadline().is_none(),
        "the session kept a timer after the link was lost"
    );
    assert!(
        pair.a.connections().next().is_none(),
        "the core kept the disconnected link"
    );
}

fn run_two_stack_session(acl_mtu: u16, peer_l2cap_mtu: u16) {
    let mut pair = Pair::new(acl_mtu);
    pair.a
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::manual(672),
        )
        .unwrap();
    pair.b
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::manual(peer_l2cap_mtu),
        )
        .unwrap();

    let mut a = Session::new(config()).unwrap();
    let mut b = Session::new(config_with_l2cap_mtu(peer_l2cap_mtu)).unwrap();
    let handle = pair.handle;
    let mut now = pair.now;
    b.listen(now, handle, channel(3)).unwrap();
    a.connect(now, handle, channel(3)).unwrap();

    let mut pending_a = PendingL2cap::default();
    let mut pending_b = PendingL2cap::default();
    let mut events_a: Vec<AppEvent> = Vec::new();
    let mut events_b: Vec<AppEvent> = Vec::new();

    let (dlci_a, dlci_b) = open_sessions(
        &mut pair,
        &mut a,
        &mut b,
        &mut pending_a,
        &mut pending_b,
        &mut events_a,
        &mut events_b,
    );
    assert_eq!(dlci_a, 6);
    assert_eq!(dlci_b, 6);
    now = pair.now;

    let to_b: Vec<u8> = (0..400u16).map(|value| (value % 251) as u8).collect();
    let to_a: Vec<u8> = (0..300u16).map(|value| (value % 239) as u8).collect();

    a.send(dlci_a, &to_b).unwrap();
    let mut sent_to_a = false;

    for _ in 0..1000 {
        tick(
            &mut pair,
            &mut a,
            &mut b,
            &mut pending_a,
            &mut pending_b,
            &mut events_a,
            &mut events_b,
            now,
        );

        if !sent_to_a && received_bytes(&events_b).len() >= to_b.len() {
            b.send(dlci_b, &to_a).unwrap();
            sent_to_a = true;
        }

        if sent_to_a && received_bytes(&events_a).len() >= to_a.len() {
            break;
        }

        now = now.wrapping_add(Duration::from_micros(1_000));
    }

    assert_eq!(received_bytes(&events_b), to_b);
    assert_eq!(received_bytes(&events_a), to_a);
    assert!(
        events_b
            .iter()
            .any(|event| matches!(event, AppEvent::Credit(6, _))),
        "B must report the credits granted by A's PN command"
    );
    assert!(
        events_a
            .iter()
            .any(|event| matches!(event, AppEvent::Credit(6, _))),
        "A must report the credits granted by B's PN response"
    );

    let max_allowed = usize::from(acl_mtu).min(usize::from(peer_l2cap_mtu) + 4);
    assert!(pair.max_outgoing_a > 0, "A sent no ACL data");
    assert!(
        pair.max_outgoing_a <= max_allowed,
        "A emitted a {} octet ACL fragment; the link allows at most {max_allowed}",
        pair.max_outgoing_a
    );

    a.handle_timeout(now);
    a.close(dlci_a).unwrap();

    for _ in 0..200 {
        tick(
            &mut pair,
            &mut a,
            &mut b,
            &mut pending_a,
            &mut pending_b,
            &mut events_a,
            &mut events_b,
            now,
        );

        if events_a
            .iter()
            .any(|event| matches!(event, AppEvent::Closed(6, _)))
            && events_b
                .iter()
                .any(|event| matches!(event, AppEvent::Closed(6, _)))
        {
            break;
        }
        now = now.wrapping_add(Duration::from_micros(1_000));
    }

    assert!(events_a.iter().any(|event| matches!(
        event,
        AppEvent::Closed(6, Status::CONNECTION_TERMINATED_BY_LOCAL_HOST)
    )));
    assert!(events_b.iter().any(|event| matches!(
        event,
        AppEvent::Closed(6, Status::REMOTE_USER_TERMINATED_CONNECTION)
    )));

    a.disconnect(now).unwrap();

    for _ in 0..200 {
        tick(
            &mut pair,
            &mut a,
            &mut b,
            &mut pending_a,
            &mut pending_b,
            &mut events_a,
            &mut events_b,
            now,
        );

        if events_a
            .iter()
            .any(|event| matches!(event, AppEvent::Closed(0, _)))
            && events_b
                .iter()
                .any(|event| matches!(event, AppEvent::Closed(0, _)))
        {
            break;
        }
        now = now.wrapping_add(Duration::from_micros(1_000));
    }

    assert!(
        events_a
            .iter()
            .any(|event| matches!(event, AppEvent::Closed(0, _))),
        "A must observe the multiplexer close"
    );
    assert!(
        events_b
            .iter()
            .any(|event| matches!(event, AppEvent::Closed(0, _))),
        "B must observe the multiplexer close"
    );
}

/// Advances both sessions and the simulated link by one tick.
#[allow(clippy::too_many_arguments)]
fn tick(
    pair: &mut Pair,
    a: &mut Session,
    b: &mut Session,
    pending_a: &mut PendingL2cap,
    pending_b: &mut PendingL2cap,
    events_a: &mut Vec<AppEvent>,
    events_b: &mut Vec<AppEvent>,
    now: Instant,
) {
    pair.now = now;
    service_actions(a, &mut pair.a, now, pending_a);
    service_actions(b, &mut pair.b, now, pending_b);

    let before_b = events_b.len();
    service_core_events(&mut pair.a, a, now, events_a);
    service_core_events(&mut pair.b, b, now, events_b);
    accept_incoming(b, &events_b[before_b..], now);

    pair.pump();
    a.handle_timeout(now);
    b.handle_timeout(now);
}

/// Runs both multiplexers until each side has opened its DLC.
fn open_sessions(
    pair: &mut Pair,
    a: &mut Session,
    b: &mut Session,
    pending_a: &mut PendingL2cap,
    pending_b: &mut PendingL2cap,
    events_a: &mut Vec<AppEvent>,
    events_b: &mut Vec<AppEvent>,
) -> (u8, u8) {
    let mut now = pair.now;

    for _ in 0..1000 {
        tick(pair, a, b, pending_a, pending_b, events_a, events_b, now);

        let dlci_a = opened_dlci(events_a);
        let dlci_b = opened_dlci(events_b);
        if let (Some(dlci_a), Some(dlci_b)) = (dlci_a, dlci_b) {
            return (dlci_a, dlci_b);
        }

        now = now.wrapping_add(Duration::from_micros(1_000));
    }

    panic!("the RFCOMM sessions did not open their DLCs");
}

fn opened_dlci(events: &[AppEvent]) -> Option<u8> {
    events.iter().find_map(|event| match event {
        AppEvent::Opened(dlci) => Some(*dlci),
        _ => None,
    })
}

#[test]
fn malformed_frames_are_reported_without_panicking() {
    let mut session = Session::new(config()).unwrap();
    let handle = ConnHandle::new(1).unwrap();
    let cid = ChannelId::new(0x40).unwrap();
    session.listen(Instant::ZERO, handle, channel(1)).unwrap();
    session
        .handle_core_event(
            Instant::ZERO,
            &Event::L2capChannelRequest {
                handle,
                cid,
                psm: PSM,
            },
        )
        .unwrap();
    while session.poll_action().is_some() {}
    session
        .handle_core_event(
            Instant::ZERO,
            &Event::L2capChannelOpened {
                handle,
                cid,
                psm: PSM,
                mtu: 672,
                direction: ChannelDirection::Inbound,
            },
        )
        .unwrap();

    let inputs: [&[u8]; 6] = [
        &[0xff; 7],
        &[0x03, 0x3f, 0x01, 0x00],
        &[0x03, 0xef, 0x7f],
        &[0x03, 0xef, 0x03, 0x83, 0x11],
        &[0x05, 0x3f, 0x01, 0x00],
        &[0x03, 0xef, 0x03, 0x7f, 0x01],
    ];
    for data in inputs {
        let _ = session.handle_core_event(Instant::ZERO, &Event::L2capData { handle, cid, data });
        while let Some(event) = session.poll_event() {
            if matches!(event, RfcommEvent::Error(_)) {
                continue;
            }
        }
    }
    assert!(session.protocol_errors() > 0);
    assert!(session.events_dropped() == 0);
}

#[test]
fn rfcomm_sdp_record_is_valid_for_the_stack() {
    static L2CAP: [Value<'static>; 2] = l2cap_protocol();
    static RFCOMM: [Value<'static>; 2] = rfcomm_protocol(ServerChannel::new(3).unwrap());
    static PROTOCOLS: [Value<'static>; 2] = [Value::Sequence(&L2CAP), Value::Sequence(&RFCOMM)];
    static CLASS_IDS: [Value<'static>; 1] = [Value::Uuid(well_known::SERIAL_PORT)];
    static BROWSE_GROUPS: [Value<'static>; 1] = [Value::Uuid(well_known::PUBLIC_BROWSE_GROUP)];
    static ATTRIBUTES: [Attribute; 4] = [
        Attribute {
            id: bt_classic_core::sdp::SERVICE_RECORD_HANDLE,
            value: Value::Uint(0x0006_0001),
        },
        Attribute {
            id: bt_classic_core::sdp::SERVICE_CLASS_ID_LIST,
            value: Value::Sequence(&CLASS_IDS),
        },
        Attribute {
            id: bt_classic_core::sdp::PROTOCOL_DESCRIPTOR_LIST,
            value: Value::Sequence(&PROTOCOLS),
        },
        Attribute {
            id: bt_classic_core::sdp::BROWSE_GROUP_LIST,
            value: Value::Sequence(&BROWSE_GROUPS),
        },
    ];
    static RECORD: ServiceRecord = ServiceRecord::new(0x0006_0001, &ATTRIBUTES);
    static DATABASE: ServiceSet = sdp_services_from_records![RECORD];

    assert_eq!(
        server_channel_from_record(&RECORD),
        Some(ServerChannel::new(3).unwrap())
    );

    let config = HostConfig {
        sdp: SdpConfig {
            services: DATABASE,
            ..SdpConfig::default()
        },
        ..HostConfig::default()
    };
    let controller = FakeController::default();
    let stack = initialized_with(&controller, config, Instant::ZERO);
    assert_eq!(stack.sdp_config_error(), None);
}
