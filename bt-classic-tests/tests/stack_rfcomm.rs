//! RFCOMM integration tests: two-stack session setup, credit-controlled data
//! exchange, teardown, malformed input, and SDP server-channel records.

mod support;

use std::collections::VecDeque;

use bt_classic_core::{
    Attribute, ChannelDirection, ChannelId, ConnHandle, DefaultStack, Duration, Event as CoreEvent,
    Instant, PsmPolicy, SdpConfig, ServiceRecord, StackConfig, Status, Value, sdp::well_known,
    sdp_records,
};
use bt_classic_rfcomm::{
    PSM, RfcommAction, RfcommConfig, RfcommEvent, RfcommInput, RfcommSession,
    sdp::{l2cap_protocol, rfcomm_protocol, server_channel_from_record},
};
use support::fake_controller::FakeController;
use support::stack::{Pair, initialized_with};

type Session = RfcommSession<8, 1024, 1024, 16>;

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
        l2cap_mtu: 672,
        max_frame_size: 127,
        initial_credits: 7,
        response_timeout: Duration::from_secs(5),
        max_retries: 3,
        auto_accept: false,
    }
}

/// Delivers queued session actions to `stack`, holding back L2CAP sends while
/// the previous SDU is still in flight.
fn service_actions(
    session: &mut Session,
    stack: &mut DefaultStack,
    now: Instant,
    pending: &mut VecDeque<(ChannelId, Vec<u8>)>,
) {
    loop {
        if let Some((cid, data)) = pending.front() {
            match stack.l2cap_send(*cid, data) {
                Ok(()) => {
                    pending.pop_front();
                }
                Err(bt_classic_core::Error::WouldBlock) => return,
                Err(error) => panic!("l2cap_send failed: {error:?}"),
            }
        }
        let Some(action) = session.poll_action() else {
            return;
        };
        match action {
            RfcommAction::L2capConnect {
                handle,
                psm,
                params,
            } => {
                stack
                    .l2cap_connect_with_params(now, handle, psm, params)
                    .unwrap();
            }
            RfcommAction::L2capAccept { cid, .. } => {
                stack.l2cap_accept(cid).unwrap();
            }
            RfcommAction::L2capReject { cid, result } => {
                stack.l2cap_reject(cid, result).unwrap();
            }
            RfcommAction::L2capSend { cid, data } => {
                pending.push_back((cid, data.to_vec()));
            }
            RfcommAction::L2capDisconnect { cid } => {
                stack.l2cap_disconnect(cid).unwrap();
            }
        }
    }
}

/// Forwards the core events relevant to RFCOMM into the session and collects
/// the resulting application events.
fn service_core_events(
    stack: &mut DefaultStack,
    session: &mut Session,
    now: Instant,
    events: &mut Vec<AppEvent>,
) {
    while let Some(event) = stack.poll_event() {
        match event {
            CoreEvent::L2capChannelRequest { handle, cid, psm } => {
                session
                    .handle_core_event(now, RfcommInput::L2capChannelRequest { handle, cid, psm })
                    .unwrap();
            }
            CoreEvent::L2capChannelOpened {
                handle,
                cid,
                psm,
                mtu,
                direction,
            } => {
                session
                    .handle_core_event(
                        now,
                        RfcommInput::L2capChannelOpened {
                            handle,
                            cid,
                            psm,
                            mtu,
                            direction,
                        },
                    )
                    .unwrap();
            }
            CoreEvent::L2capData { handle, cid, data } => {
                session
                    .handle_core_event(now, RfcommInput::L2capData { handle, cid, data })
                    .unwrap();
            }
            CoreEvent::L2capChannelClosed {
                handle,
                cid,
                reason,
            } => {
                session
                    .handle_core_event(
                        now,
                        RfcommInput::L2capChannelClosed {
                            handle,
                            cid,
                            reason,
                        },
                    )
                    .unwrap();
            }
            CoreEvent::L2capTxReady { cid } => {
                session
                    .handle_core_event(now, RfcommInput::L2capTxReady { cid })
                    .unwrap();
            }
            CoreEvent::Disconnected { handle, reason, .. } => {
                session
                    .handle_core_event(now, RfcommInput::Disconnected { handle, reason })
                    .unwrap();
            }
            _ => {}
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
    let mut pair = Pair::new(672);
    pair.a.register_psm(PSM, PsmPolicy::manual(672)).unwrap();
    pair.b.register_psm(PSM, PsmPolicy::manual(672)).unwrap();

    let mut a = Session::new(config()).unwrap();
    let mut b = Session::new(config()).unwrap();
    let handle = pair.handle;
    let mut now = pair.now;
    b.listen(now, handle, 3).unwrap();
    a.connect(now, handle, 3).unwrap();

    let mut pending_a = VecDeque::new();
    let mut pending_b = VecDeque::new();
    let mut events_a: Vec<AppEvent> = Vec::new();
    let mut events_b: Vec<AppEvent> = Vec::new();

    let to_b: Vec<u8> = (0..400u16).map(|value| (value % 251) as u8).collect();
    let to_a: Vec<u8> = (0..300u16).map(|value| (value % 239) as u8).collect();
    let mut dlci_a = None;
    let mut dlci_b = None;
    let mut sent_to_b = false;
    let mut sent_to_a = false;

    for _ in 0..1000 {
        pair.now = now;
        service_actions(&mut a, &mut pair.a, now, &mut pending_a);
        service_actions(&mut b, &mut pair.b, now, &mut pending_b);

        let before_a = events_a.len();
        service_core_events(&mut pair.a, &mut a, now, &mut events_a);
        let before_b = events_b.len();
        service_core_events(&mut pair.b, &mut b, now, &mut events_b);
        accept_incoming(&mut b, &events_b[before_b..], now);
        let _ = before_a;

        for event in &events_a {
            if let AppEvent::Opened(dlci) = event {
                dlci_a = Some(*dlci);
            }
        }
        for event in &events_b {
            if let AppEvent::Opened(dlci) = event {
                dlci_b = Some(*dlci);
            }
        }

        pair.pump();
        a.handle_timeout(now);
        b.handle_timeout(now);

        if let (Some(dlci), false) = (dlci_a, sent_to_b) {
            if dlci_b.is_some() {
                a.send(dlci, &to_b).unwrap();
                sent_to_b = true;
            }
        }

        if sent_to_b && !sent_to_a && received_bytes(&events_b).len() >= to_b.len() {
            if let Some(dlci) = dlci_b {
                b.send(dlci, &to_a).unwrap();
                sent_to_a = true;
            }
        }

        if sent_to_a
            && received_bytes(&events_a).len() >= to_a.len()
            && events_a
                .iter()
                .any(|event| matches!(event, AppEvent::Opened(_)))
            && events_b
                .iter()
                .any(|event| matches!(event, AppEvent::Opened(_)))
        {
            break;
        }

        now = now.wrapping_add(Duration::from_micros(1_000));
    }

    let dlci_a = dlci_a.expect("A must open its DLC");
    let dlci_b = dlci_b.expect("B must open its DLC");
    assert_eq!(dlci_a, 6);
    assert_eq!(dlci_b, 6);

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

    a.handle_timeout(now);
    a.close(dlci_a).unwrap();

    for _ in 0..200 {
        pair.now = now;
        service_actions(&mut a, &mut pair.a, now, &mut pending_a);
        service_actions(&mut b, &mut pair.b, now, &mut pending_b);
        service_core_events(&mut pair.a, &mut a, now, &mut events_a);
        let before_b = events_b.len();
        service_core_events(&mut pair.b, &mut b, now, &mut events_b);
        accept_incoming(&mut b, &events_b[before_b..], now);
        pair.pump();
        a.handle_timeout(now);
        b.handle_timeout(now);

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
        pair.now = now;
        service_actions(&mut a, &mut pair.a, now, &mut pending_a);
        service_actions(&mut b, &mut pair.b, now, &mut pending_b);
        service_core_events(&mut pair.a, &mut a, now, &mut events_a);
        let before_b = events_b.len();
        service_core_events(&mut pair.b, &mut b, now, &mut events_b);
        accept_incoming(&mut b, &events_b[before_b..], now);
        pair.pump();
        a.handle_timeout(now);
        b.handle_timeout(now);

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

#[test]
fn malformed_frames_are_reported_without_panicking() {
    let mut session = Session::new(config()).unwrap();
    let handle = ConnHandle::new(1).unwrap();
    let cid = ChannelId::new(0x40).unwrap();
    session.listen(Instant::ZERO, handle, 1).unwrap();
    session
        .handle_core_event(
            Instant::ZERO,
            RfcommInput::L2capChannelRequest {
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
            RfcommInput::L2capChannelOpened {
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
        let _ =
            session.handle_core_event(Instant::ZERO, RfcommInput::L2capData { handle, cid, data });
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
    static RFCOMM: [Value<'static>; 2] = rfcomm_protocol(3);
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
    static DATABASE: &[ServiceRecord] = sdp_records![RECORD];

    assert_eq!(server_channel_from_record(&RECORD), Some(3));

    let config = StackConfig {
        sdp: SdpConfig {
            server: Some(DATABASE),
            ..SdpConfig::default()
        },
        ..StackConfig::default()
    };
    let controller = FakeController::default();
    let stack = initialized_with(&controller, config, Instant::ZERO);
    assert_eq!(stack.sdp_config_error(), None);
}
