mod support;

use bt_classic_core::{
    BdAddr, ChannelId, ChannelState, ConnHandle, DefaultStack, Event, Instant, PbFlag, PsmPolicy,
    StackConfig, Status, hci::codes::op,
};
use support::fake_controller::FakeController;

const PEER_A: BdAddr = BdAddr::new([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
const PEER_B: BdAddr = BdAddr::new([0x66, 0x55, 0x44, 0x33, 0x22, 0x11]);
const PSM: u16 = 0x1001;
const SIGNALING_CID: u16 = 0x0001;

/// An owned summary of the events relevant to L2CAP tests.
#[derive(Debug, PartialEq, Eq)]
enum TestEvent {
    Request {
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
    Overrun {
        cid: Option<ChannelId>,
    },
    Other,
}

fn drain(stack: &mut DefaultStack) -> Vec<TestEvent> {
    let mut events = Vec::new();
    while let Some(event) = stack.poll_event() {
        events.push(match event {
            Event::L2capChannelRequest { cid, psm, .. } => TestEvent::Request { cid, psm },
            Event::L2capChannelOpened {
                handle,
                cid,
                psm,
                mtu,
            } => TestEvent::Opened {
                handle,
                cid,
                psm,
                mtu,
            },
            Event::L2capData { handle, cid, data } => TestEvent::Data {
                handle,
                cid,
                data: data.to_vec(),
            },
            Event::L2capChannelClosed {
                handle,
                cid,
                reason,
            } => TestEvent::Closed {
                handle,
                cid,
                reason,
            },
            Event::L2capTxReady { cid } => TestEvent::TxReady { cid },
            Event::RxOverrun { cid, .. } => TestEvent::Overrun { cid },
            _ => TestEvent::Other,
        });
    }
    events
}

fn initialized(controller: &FakeController, now: Instant) -> DefaultStack {
    let mut stack = DefaultStack::new(StackConfig::default());
    stack.init(now);
    controller.run_until_ready(&mut stack, now).unwrap();
    stack
}

/// Injects an ACL connection and completes the post-connection HCI link
/// information sequence so the stack has no commands in flight.
fn establish_link(
    stack: &mut DefaultStack,
    controller: &FakeController,
    now: Instant,
    handle: ConnHandle,
    peer: BdAddr,
) {
    controller.connection_complete(stack, now, Status::SUCCESS, handle, peer, 0x01, false);

    for _ in 0..8 {
        let commands = controller.poll_commands(stack);
        if commands.is_empty() {
            break;
        }
        for command in commands {
            match command.opcode {
                op::READ_REMOTE_SUPPORTED_FEATURES => {
                    controller.command_status(stack, now, command.opcode, Status::SUCCESS);
                    controller.read_remote_supported_features_complete(
                        stack,
                        now,
                        Status::SUCCESS,
                        handle,
                        [0x11; 8],
                    );
                }
                op::READ_REMOTE_EXTENDED_FEATURES => {
                    controller.command_status(stack, now, command.opcode, Status::SUCCESS);
                    controller.read_remote_extended_features_complete(
                        stack,
                        now,
                        Status::SUCCESS,
                        handle,
                        0,
                        0,
                        [0x22; 8],
                    );
                }
                op::READ_REMOTE_VERSION_INFORMATION => {
                    controller.command_status(stack, now, command.opcode, Status::SUCCESS);
                    controller.read_remote_version_information_complete(
                        stack,
                        now,
                        Status::SUCCESS,
                        handle,
                        0x0b,
                        0x000f,
                        0x1234,
                    );
                }
                other => panic!("unexpected link-info opcode 0x{other:04x}"),
            }
        }
    }
}

/// Exchanges every pending ACL fragment in both directions until the stacks
/// are idle, completing each fragment on the sending side.
fn pump(
    a: &mut DefaultStack,
    ca: &FakeController,
    b: &mut DefaultStack,
    cb: &FakeController,
    now: Instant,
) {
    let mut buffer = [0u8; 1024];

    for _ in 0..512 {
        let mut progressed = false;

        while let Some(tx) = a.poll_acl(&mut buffer) {
            let handle = tx.handle;
            let pb = tx.pb;
            let data = tx.data.to_vec();

            b.handle_acl_data(now, handle, pb, &data).unwrap();
            ca.completed_packets(a, now, handle, 1);
            progressed = true;
        }

        while let Some(tx) = b.poll_acl(&mut buffer) {
            let handle = tx.handle;
            let pb = tx.pb;
            let data = tx.data.to_vec();

            a.handle_acl_data(now, handle, pb, &data).unwrap();
            cb.completed_packets(b, now, handle, 1);
            progressed = true;
        }

        if !progressed {
            return;
        }
    }

    panic!("simulated link did not settle");
}

struct Pair {
    a: DefaultStack,
    ca: FakeController,
    b: DefaultStack,
    cb: FakeController,
    cid_a: ChannelId,
    cid_b: ChannelId,
    handle: ConnHandle,
    now: Instant,
}

fn open_pair(acl_mtu: u16, auto_accept: bool) -> Pair {
    let now = Instant::from_micros(0);
    let mut ca = FakeController::default();
    let mut cb = FakeController::default();
    ca.acl_mtu = acl_mtu;
    cb.acl_mtu = acl_mtu;

    let mut a = initialized(&ca, now);
    let mut b = initialized(&cb, now);
    let handle = ConnHandle::new(1).unwrap();
    establish_link(&mut a, &ca, now, handle, PEER_A);
    establish_link(&mut b, &cb, now, handle, PEER_B);

    let policy = if auto_accept {
        PsmPolicy::accepting(672)
    } else {
        PsmPolicy::manual(672)
    };
    b.register_psm(PSM, policy).unwrap();

    let cid_a = a.l2cap_connect(now, handle, PSM).unwrap();
    pump(&mut a, &ca, &mut b, &cb, now);

    let (cid_b, b_opened) = if auto_accept {
        let events = drain(&mut b);
        let cid = events
            .iter()
            .find_map(|event| match event {
                TestEvent::Opened { cid, .. } => Some(*cid),
                _ => None,
            })
            .expect("peer did not report an opened channel");
        (cid, true)
    } else {
        let event = drain(&mut b)
            .into_iter()
            .find(|event| matches!(event, TestEvent::Request { .. }))
            .expect("application did not receive a channel request");
        let TestEvent::Request { cid, .. } = event else {
            unreachable!()
        };
        b.l2cap_accept(cid).unwrap();
        pump(&mut a, &ca, &mut b, &cb, now);
        let opened = drain(&mut b)
            .into_iter()
            .any(|event| matches!(event, TestEvent::Opened { .. }));
        (cid, opened)
    };

    let a_opened = drain(&mut a)
        .into_iter()
        .any(|event| matches!(event, TestEvent::Opened { .. }));
    assert!(a_opened, "initiator did not report an opened channel");
    assert!(b_opened, "responder did not report an opened channel");
    assert_eq!(
        a.l2cap_channel(cid_a).map(|info| info.state),
        Some(ChannelState::Open)
    );
    assert_eq!(
        b.l2cap_channel(cid_b).map(|info| info.state),
        Some(ChannelState::Open)
    );

    Pair {
        a,
        ca,
        b,
        cb,
        cid_a,
        cid_b,
        handle,
        now,
    }
}

fn l2cap_pdu(cid: u16, payload: &[u8]) -> Vec<u8> {
    let mut pdu = Vec::new();
    pdu.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    pdu.extend_from_slice(&cid.to_le_bytes());
    pdu.extend_from_slice(payload);
    pdu
}

fn signal_command(code: u8, identifier: u8, data: &[u8]) -> Vec<u8> {
    let mut pdu = Vec::new();
    pdu.push(code);
    pdu.push(identifier);
    pdu.extend_from_slice(&(data.len() as u16).to_le_bytes());
    pdu.extend_from_slice(data);
    pdu
}

/// Polls one complete outgoing PDU and acknowledges the ACL fragment.
fn poll_pdu(stack: &mut DefaultStack, controller: &FakeController, now: Instant) -> Vec<u8> {
    let mut buffer = [0u8; 1024];
    let tx = stack
        .poll_acl(&mut buffer)
        .expect("expected an outgoing PDU");
    assert_eq!(tx.pb, PbFlag::Complete, "test expects a single fragment");
    let handle = tx.handle;
    let data = tx.data.to_vec();
    controller.completed_packets(stack, now, handle, 1);
    data
}

fn inject_signaling(stack: &mut DefaultStack, now: Instant, handle: ConnHandle, command: &[u8]) {
    let packet = l2cap_pdu(SIGNALING_CID, command);
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &packet)
        .unwrap();
}

#[test]
fn outbound_channel_opens_with_auto_accept() {
    let pair = open_pair(1024, true);
    assert_eq!(pair.a.l2cap_channels().count(), 1);
    assert_eq!(pair.b.l2cap_channels().count(), 1);
    assert_eq!(
        pair.a.l2cap_channel(pair.cid_a).unwrap().remote_mtu,
        Some(672)
    );
}

#[test]
fn inbound_channel_requires_explicit_accept() {
    let pair = open_pair(1024, false);
    assert_eq!(
        pair.a.l2cap_channel(pair.cid_a).unwrap().state,
        ChannelState::Open
    );
    assert_eq!(
        pair.b.l2cap_channel(pair.cid_b).unwrap().state,
        ChannelState::Open
    );
}

#[test]
fn sdu_larger_than_acl_mtu_is_fragmented_and_reassembled() {
    let mut pair = open_pair(27, true);
    let payload: Vec<u8> = (0..300).map(|index| (index % 251) as u8).collect();

    pair.a.l2cap_send(pair.cid_a, &payload).unwrap();
    assert_eq!(
        pair.a.l2cap_send(pair.cid_a, &[1, 2, 3]),
        Err(bt_classic_core::Error::WouldBlock)
    );

    pump(&mut pair.a, &pair.ca, &mut pair.b, &pair.cb, pair.now);

    let events = drain(&mut pair.b);
    let received = events
        .iter()
        .find_map(|event| match event {
            TestEvent::Data { data, cid, handle } => {
                assert_eq!(*cid, pair.cid_b);
                assert_eq!(*handle, pair.handle);
                Some(data.clone())
            }
            _ => None,
        })
        .expect("peer did not receive the SDU");
    assert_eq!(received, payload);

    let a_events = drain(&mut pair.a);
    assert!(
        a_events
            .iter()
            .any(|event| matches!(event, TestEvent::TxReady { cid } if *cid == pair.cid_a)),
        "initiator did not report TX readiness"
    );

    // The TX buffer is free again after the ready event.
    pair.a.l2cap_send(pair.cid_a, &[1, 2, 3]).unwrap();
}

#[test]
fn channel_disconnect_is_clean() {
    let mut pair = open_pair(1024, true);

    pair.a.l2cap_disconnect(pair.cid_a).unwrap();
    pump(&mut pair.a, &pair.ca, &mut pair.b, &pair.cb, pair.now);

    let a_events = drain(&mut pair.a);
    let b_events = drain(&mut pair.b);
    assert!(
        a_events.iter().any(
            |event| matches!(event, TestEvent::Closed { cid, reason, .. } if *cid == pair.cid_a && *reason == Status::SUCCESS)
        ),
        "initiator did not report channel closure: {a_events:?}"
    );
    assert!(
        b_events.iter().any(
            |event| matches!(event, TestEvent::Closed { cid, reason, .. } if *cid == pair.cid_b && *reason == Status::SUCCESS)
        ),
        "responder did not report channel closure: {b_events:?}"
    );
    assert!(pair.a.l2cap_channel(pair.cid_a).is_none());
    assert!(pair.b.l2cap_channel(pair.cid_b).is_none());
    assert_eq!(
        pair.a.l2cap_disconnect(pair.cid_a),
        Err(bt_classic_core::Error::NotFound)
    );
    assert_eq!(pair.a.outstanding_acl_packets_for(pair.handle), Some(0));
}

#[test]
fn unknown_psm_is_rejected() {
    let now = Instant::from_micros(0);
    let ca = FakeController::default();
    let cb = FakeController::default();
    let mut a = initialized(&ca, now);
    let mut b = initialized(&cb, now);
    let handle = ConnHandle::new(2).unwrap();
    establish_link(&mut a, &ca, now, handle, PEER_A);
    establish_link(&mut b, &cb, now, handle, PEER_B);
    drain(&mut a);
    drain(&mut b);

    let cid = a.l2cap_connect(now, handle, PSM).unwrap();
    pump(&mut a, &ca, &mut b, &cb, now);

    let events = drain(&mut a);
    assert!(
        events.iter().any(
            |event| matches!(event, TestEvent::Closed { cid: closed, reason, .. } if *closed == cid && *reason == Status::UNSUPPORTED_FEATURE)
        ),
        "unknown PSM did not close the channel: {events:?}"
    );
    assert!(a.l2cap_channel(cid).is_none());
    assert_eq!(a.l2cap_channels().count(), 0);
}

#[test]
fn unknown_cid_in_configuration_gets_a_command_reject() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(3).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain(&mut stack);

    let configure = signal_command(0x04, 9, &[0x42, 0x00, 0x00, 0x00]);
    let packet = l2cap_pdu(SIGNALING_CID, &configure);
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &packet)
        .unwrap();

    let response = poll_pdu(&mut stack, &controller, now);
    // L2CAP header (4) + signaling header (4): command code 0x01
    // (Command Reject), identifier 9.
    assert_eq!(&response[..6], &[0x06, 0x00, 0x01, 0x00, 0x01, 9]);
    // Reject reason: invalid CID in request.
    assert_eq!(&response[8..10], &[0x02, 0x00]);
}

#[test]
fn malformed_pdu_is_rejected_and_stack_remains_usable() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(4).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain(&mut stack);

    // Declares four payload bytes but supplies only two.
    let truncated = [0x04, 0x00, 0x01, 0x00, 0x01, 0x02];
    assert_eq!(
        stack.handle_acl_data(now, handle, PbFlag::Complete, &truncated),
        Err(bt_classic_core::Error::Malformed)
    );
    assert_eq!(stack.l2cap_protocol_errors(), 1);

    // A well-formed echo request is still answered after the malformed PDU.
    let echo = signal_command(0x08, 5, &[0xaa, 0xbb]);
    let packet = l2cap_pdu(SIGNALING_CID, &echo);
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &packet)
        .unwrap();
    let response = poll_pdu(&mut stack, &controller, now);
    assert_eq!(&response[4..6], &[0x09, 5]);
    assert_eq!(&response[8..], &[0xaa, 0xbb]);
}

#[test]
fn configuration_rejection_closes_the_channel() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(5).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain(&mut stack);

    let cid = stack.l2cap_connect(now, handle, PSM).unwrap();

    // Consume the outgoing Connection Request to learn its identifier.
    let request = poll_pdu(&mut stack, &controller, now);
    let connection_request_id = request[5];
    let mut response_data = Vec::new();
    response_data.extend_from_slice(&0x0042u16.to_le_bytes()); // peer CID
    response_data.extend_from_slice(&cid.raw().to_le_bytes()); // our CID
    response_data.extend_from_slice(&0u16.to_le_bytes()); // result: success
    response_data.extend_from_slice(&0u16.to_le_bytes()); // status
    let response = signal_command(0x03, connection_request_id, &response_data);
    let packet = l2cap_pdu(SIGNALING_CID, &response);
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &packet)
        .unwrap();

    // The stack now sends a Configure Request; reject it.
    let configure_request = poll_pdu(&mut stack, &controller, now);
    let configure_request_id = configure_request[5];
    let mut configure_response = Vec::new();
    configure_response.extend_from_slice(&cid.raw().to_le_bytes()); // source CID
    configure_response.extend_from_slice(&0u16.to_le_bytes()); // flags
    configure_response.extend_from_slice(&1u16.to_le_bytes()); // unacceptable
    let response = signal_command(0x05, configure_request_id, &configure_response);
    let packet = l2cap_pdu(SIGNALING_CID, &response);
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &packet)
        .unwrap();

    let events = drain(&mut stack);
    assert!(
        events
            .iter()
            .any(|event| matches!(event, TestEvent::Closed { cid: closed, .. } if *closed == cid)),
        "configuration failure did not close the channel: {events:?}"
    );
    assert!(stack.l2cap_channel(cid).is_none());
}

#[test]
fn echo_and_information_requests_are_answered() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(6).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain(&mut stack);

    inject_signaling(
        &mut stack,
        now,
        handle,
        &signal_command(0x08, 1, &[0xaa, 0xbb]),
    );
    let echo = poll_pdu(&mut stack, &controller, now);
    assert_eq!(&echo[4..6], &[0x09, 1]);
    assert_eq!(&echo[8..], &[0xaa, 0xbb]);

    inject_signaling(
        &mut stack,
        now,
        handle,
        &signal_command(0x0a, 2, &[0x02, 0x00]),
    );
    let extended = poll_pdu(&mut stack, &controller, now);
    assert_eq!(&extended[4..8], &[0x0b, 2, 0x08, 0x00]);
    assert_eq!(&extended[8..10], &[0x02, 0x00]); // info type
    assert_eq!(&extended[10..12], &[0x00, 0x00]); // success
    assert_eq!(&extended[12..16], &[0x05, 0x00, 0x00, 0x00]); // ERTM + FCS

    inject_signaling(
        &mut stack,
        now,
        handle,
        &signal_command(0x0a, 3, &[0x03, 0x00]),
    );
    let fixed = poll_pdu(&mut stack, &controller, now);
    assert_eq!(&fixed[8..10], &[0x03, 0x00]); // info type
    assert_eq!(&fixed[10..12], &[0x00, 0x00]); // success
    assert_eq!(&fixed[12..16], &[0x01, 0x00, 0x00, 0x00]);

    inject_signaling(
        &mut stack,
        now,
        handle,
        &signal_command(0x0a, 4, &[0x7f, 0x00]),
    );
    let unsupported = poll_pdu(&mut stack, &controller, now);
    assert_eq!(&unsupported[8..10], &[0x7f, 0x00]); // info type
    assert_eq!(&unsupported[10..12], &[0x01, 0x00]); // not supported
}

#[test]
fn disconnect_before_connection_response_closes_locally() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(7).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain(&mut stack);

    let cid = stack.l2cap_connect(now, handle, PSM).unwrap();
    assert_eq!(
        stack.l2cap_channel(cid).unwrap().state,
        ChannelState::WaitConnectRsp
    );
    stack.l2cap_disconnect(cid).unwrap();

    let events = drain(&mut stack);
    assert!(
        events
            .iter()
            .any(|event| matches!(event, TestEvent::Closed { cid: closed, .. } if *closed == cid)),
        "channel was not closed: {events:?}"
    );
    assert!(stack.l2cap_channel(cid).is_none());

    // The queued Connection Request is withdrawn with the channel.
    let mut buffer = [0u8; 64];
    assert!(stack.poll_acl(&mut buffer).is_none());
}

#[test]
fn inbound_waiting_channel_can_be_disconnected() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(8).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain(&mut stack);
    stack.register_psm(PSM, PsmPolicy::manual(672)).unwrap();

    let psm = PSM.to_le_bytes();
    inject_signaling(
        &mut stack,
        now,
        handle,
        &signal_command(0x02, 1, &[psm[0], psm[1], 0x42, 0x00]),
    );
    let events = drain(&mut stack);
    let cid = events
        .iter()
        .find_map(|event| match event {
            TestEvent::Request { cid, .. } => Some(*cid),
            _ => None,
        })
        .expect("no channel request");
    assert_eq!(
        stack.l2cap_channel(cid).unwrap().state,
        ChannelState::WaitConnect
    );

    stack.l2cap_disconnect(cid).unwrap();
    let events = drain(&mut stack);
    assert!(
        events
            .iter()
            .any(|event| matches!(event, TestEvent::Closed { cid: closed, .. } if *closed == cid)),
        "channel was not closed: {events:?}"
    );
}

#[test]
fn inbound_request_can_be_rejected() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(9).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain(&mut stack);
    stack.register_psm(PSM, PsmPolicy::manual(672)).unwrap();

    let psm = PSM.to_le_bytes();
    inject_signaling(
        &mut stack,
        now,
        handle,
        &signal_command(0x02, 1, &[psm[0], psm[1], 0x42, 0x00]),
    );
    let events = drain(&mut stack);
    let cid = events
        .iter()
        .find_map(|event| match event {
            TestEvent::Request { cid, .. } => Some(*cid),
            _ => None,
        })
        .expect("no channel request");

    stack
        .l2cap_reject(cid, bt_classic_core::ConnectionResult::PsmNotSupported)
        .unwrap();
    let response = poll_pdu(&mut stack, &controller, now);
    assert_eq!(&response[4..8], &[0x03, 1, 0x08, 0x00]);
    assert_eq!(&response[8..10], &[0x00, 0x00]); // destination CID
    assert_eq!(&response[10..12], &[0x42, 0x00]); // source CID
    assert_eq!(&response[12..14], &[0x02, 0x00]); // PSM not supported
    assert!(stack.l2cap_channel(cid).is_none());
}

#[test]
fn l2cap_timeout_closes_the_channel() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = StackConfig {
        l2cap_rtx: bt_classic_core::Duration::from_millis(100),
        ..StackConfig::default()
    };
    let mut stack = DefaultStack::new(config);
    stack.init(now);
    controller.run_until_ready(&mut stack, now).unwrap();
    let handle = ConnHandle::new(10).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain(&mut stack);

    let cid = stack.l2cap_connect(now, handle, PSM).unwrap();
    let deadline = stack.next_deadline().unwrap();
    stack.handle_timeout(deadline);

    let events = drain(&mut stack);
    assert!(
        events.iter().any(
            |event| matches!(event, TestEvent::Closed { cid: closed, reason, .. } if *closed == cid && *reason == Status::HOST_TIMEOUT)
        ),
        "channel did not time out: {events:?}"
    );
    assert!(stack.l2cap_channel(cid).is_none());
}

#[test]
fn l2cap_handshake_works_with_four_byte_acl_fragments() {
    let mut pair = open_pair(4, true);
    let payload = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10];

    pair.a.l2cap_send(pair.cid_a, &payload).unwrap();
    pump(&mut pair.a, &pair.ca, &mut pair.b, &pair.cb, pair.now);

    let events = drain(&mut pair.b);
    assert!(
        events
            .iter()
            .any(|event| matches!(event, TestEvent::Data { data, .. } if data == &payload)),
        "payload was not reassembled: {events:?}"
    );
}

#[test]
fn second_sdu_is_dropped_until_the_first_event_is_drained() {
    let mut pair = open_pair(1024, true);

    pair.a.l2cap_send(pair.cid_a, &[1, 2, 3]).unwrap();
    pump(&mut pair.a, &pair.ca, &mut pair.b, &pair.cb, pair.now);

    // Do not drain the peer: its channel RX buffer is still busy.
    pair.a.l2cap_send(pair.cid_a, &[4, 5, 6]).unwrap();
    pump(&mut pair.a, &pair.ca, &mut pair.b, &pair.cb, pair.now);

    let events = drain(&mut pair.b);
    assert!(
        events
            .iter()
            .any(|event| matches!(event, TestEvent::Data { data, .. } if data == &[1, 2, 3])),
        "first SDU was not delivered: {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|event| matches!(event, TestEvent::Overrun { .. })),
        "overrun was not reported: {events:?}"
    );
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, TestEvent::Data { data, .. } if data == &[4, 5, 6]))
    );
}
