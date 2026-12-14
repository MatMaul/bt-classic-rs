mod support;

use bt_classic_core::{
    ChannelId, ChannelState, DefaultHost, EncryptionEnabled, Event, HostConfig, L2capAction,
    L2capChannelParams, OwnerId, PendingActions, PsmPolicy, RX_OVERRUN_LIMIT, SecurityRequirements,
};
use bt_core::{ConnHandle, Error, Instant, PbFlag, Status};
use support::{
    fake_controller::FakeController,
    stack::{
        PEER_A, PEER_B, Pair as LinkPair, answer_feature_query, establish_link, initialized,
        l2cap_pdu, poll_pdu, pump, signal_command,
    },
};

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
    Reconfiguring {
        cid: ChannelId,
        mtu: u16,
    },
    Reconfigured {
        cid: ChannelId,
        mtu: u16,
    },
    TxReady {
        cid: ChannelId,
    },
    Overrun {
        cid: Option<ChannelId>,
    },
    Other,
}

fn drain(stack: &mut DefaultHost) -> Vec<TestEvent> {
    let mut events = Vec::new();
    while let Some(event) = stack.poll_event() {
        events.push(match event {
            Event::L2capChannelRequest { cid, psm, .. } => TestEvent::Request { cid, psm },
            Event::L2capChannelOpened {
                handle,
                cid,
                psm,
                mtu,
                ..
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
            Event::L2capChannelReconfiguring { cid, mtu, .. } => {
                TestEvent::Reconfiguring { cid, mtu }
            }
            Event::L2capChannelReconfigured { cid, mtu, .. } => {
                TestEvent::Reconfigured { cid, mtu }
            }
            Event::L2capTxReady { cid } => TestEvent::TxReady { cid },
            Event::RxOverrun { cid, .. } => TestEvent::Overrun { cid },
            _ => TestEvent::Other,
        });
    }
    events
}

struct Pair {
    a: DefaultHost,
    ca: FakeController,
    b: DefaultHost,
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
    b.register_psm(bt_classic_core::Psm::new(PSM).unwrap(), policy)
        .unwrap();

    let cid_a = a
        .l2cap_connect(now, handle, bt_classic_core::Psm::new(PSM).unwrap())
        .unwrap();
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

fn inject_signaling(stack: &mut DefaultHost, now: Instant, handle: ConnHandle, command: &[u8]) {
    let packet = l2cap_pdu(SIGNALING_CID, command);
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &packet)
        .unwrap();
}

#[test]
fn outbound_pdu_targets_the_peer_channel_cid() {
    let now = Instant::from_micros(0);
    let ca = FakeController::default();
    let cb = FakeController::default();
    let mut a = initialized(&ca, now);
    let mut b = initialized(&cb, now);
    let handle = ConnHandle::new(1).unwrap();
    establish_link(&mut a, &ca, now, handle, PEER_A);
    establish_link(&mut b, &cb, now, handle, PEER_B);

    // Burn the first local CID with a connection that the peer rejects, so the
    // two sides allocate different local CIDs for the channel below.
    let _ = a
        .l2cap_connect(now, handle, bt_classic_core::Psm::new(PSM).unwrap())
        .unwrap();
    pump(&mut a, &ca, &mut b, &cb, now);
    drain(&mut a);

    b.register_psm(
        bt_classic_core::Psm::new(PSM).unwrap(),
        PsmPolicy::accepting(672),
    )
    .unwrap();
    let local = a
        .l2cap_connect(now, handle, bt_classic_core::Psm::new(PSM).unwrap())
        .unwrap();
    pump(&mut a, &ca, &mut b, &cb, now);
    let remote = drain(&mut b)
        .into_iter()
        .find_map(|event| match event {
            TestEvent::Opened { cid, .. } => Some(cid),
            _ => None,
        })
        .expect("peer did not open the channel");
    assert_ne!(local, remote, "test needs distinct local and remote CIDs");

    a.l2cap_send(local, &[0xaa, 0xbb]).unwrap();
    let pdu = poll_pdu(&mut a, &ca, now);
    assert_eq!(
        u16::from_le_bytes([pdu[2], pdu[3]]),
        remote.raw(),
        "the L2CAP CID must name the peer's channel endpoint"
    );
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
        Err(bt_core::Error::WouldBlock)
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
        Err(bt_core::Error::NotFound)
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

    let cid = a
        .l2cap_connect(now, handle, bt_classic_core::Psm::new(PSM).unwrap())
        .unwrap();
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
fn outbound_connect_rejects_an_invalid_psm() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(20).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain(&mut stack);

    // `0x0305` has an odd high octet (Vol 3 Part A §4.2, Table 4.5 note 1).
    let mut pending = bt_classic_core::PendingL2cap::default();
    assert_eq!(
        pending.connect(
            &mut stack,
            now,
            handle,
            0x0305,
            L2capChannelParams::basic(672),
        ),
        Err(Error::InvalidParameter)
    );

    assert_eq!(stack.l2cap_channels().count(), 0);
    assert!(
        stack.poll_acl(&mut [0u8; 64]).is_none(),
        "an invalid PSM must not produce a Connection Request"
    );
}

#[test]
fn inbound_connection_request_with_a_malformed_psm_is_rejected() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(21).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain(&mut stack);

    // The PSM field ends at the first octet with the least significant bit
    // clear (Vol 3 Part A §4.2). Here that is the Source CID's low octet, so the
    // field leaves only one octet for the two-octet Source CID: the command is
    // malformed.
    let request = signal_command(0x02, 7, &[0x01, 0x01, 0x42, 0x00]);
    let packet = l2cap_pdu(SIGNALING_CID, &request);
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &packet)
        .unwrap();

    let response = poll_pdu(&mut stack, &controller, now);
    // Command Reject with identifier 7 and reason `Command not understood`.
    assert_eq!(
        &response[..8],
        &[0x06, 0x00, 0x01, 0x00, 0x01, 7, 0x02, 0x00]
    );
    assert_eq!(&response[8..], &0x0000u16.to_le_bytes());

    assert_eq!(stack.l2cap_channels().count(), 0);
    assert!(
        !drain(&mut stack)
            .iter()
            .any(|event| matches!(event, TestEvent::Request { .. })),
        "a malformed PSM must not reach the application"
    );
}

#[test]
fn inbound_connection_request_with_a_multi_octet_psm_is_psm_not_supported() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(22).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain(&mut stack);

    // A well-formed three-octet PSM (Vol 3 Part A §4.2): 0x01 and 0x03 are odd,
    // 0x20 terminates the field, and 0x0042 is the Source CID. Its value is
    // wider than the 16-bit registry, so no service can be registered for it.
    let request = signal_command(0x02, 8, &[0x01, 0x03, 0x20, 0x42, 0x00]);
    let packet = l2cap_pdu(SIGNALING_CID, &request);
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &packet)
        .unwrap();

    let response = poll_pdu(&mut stack, &controller, now);
    assert_eq!(
        &response[4..6],
        &[0x03, 8],
        "expected a Connection Response"
    );
    // Destination CID 0, echoed Source CID, result `PSM Not Supported`.
    assert_eq!(&response[8..12], &[0x00, 0x00, 0x42, 0x00]);
    assert_eq!(&response[12..14], &0x0002u16.to_le_bytes());

    assert_eq!(stack.l2cap_channels().count(), 0);
    assert!(
        !drain(&mut stack)
            .iter()
            .any(|event| matches!(event, TestEvent::Request { .. })),
        "a multi-octet PSM must not reach the application"
    );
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
    // (Command Reject), identifier 9, and a 6-octet reject payload.
    assert_eq!(
        &response[..8],
        &[0x0a, 0x00, 0x01, 0x00, 0x01, 9, 0x06, 0x00]
    );
    // Reject reason 0x0002 (invalid CID in request) echoes the request's
    // Destination CID and Source CID.
    assert_eq!(&response[8..], &[0x02, 0x00, 0x42, 0x00, 0x00, 0x00]);
}

#[test]
fn disconnection_request_with_wrong_source_cid_is_silently_discarded() {
    let mut pair = open_pair(1024, true);

    // The DCID names B's channel, but the SCID names no channel A owns.
    let mut wrong = Vec::new();
    wrong.extend_from_slice(&pair.cid_b.raw().to_le_bytes());
    wrong.extend_from_slice(&(pair.cid_a.raw() + 1).to_le_bytes());
    inject_signaling(
        &mut pair.b,
        pair.now,
        pair.handle,
        &signal_command(0x06, 20, &wrong),
    );

    let events = drain(&mut pair.b);
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, TestEvent::Closed { .. })),
        "a wrong SCID must not close the channel: {events:?}"
    );
    let mut buffer = [0u8; 64];
    assert!(
        pair.b.poll_acl(&mut buffer).is_none(),
        "a wrong SCID must not be answered"
    );
    assert_eq!(
        pair.b.l2cap_channel(pair.cid_b).map(|info| info.state),
        Some(ChannelState::Open)
    );
    assert_eq!(pair.b.l2cap_protocol_errors(), 0);

    // The matching request is answered and closes the channel.
    let mut correct = Vec::new();
    correct.extend_from_slice(&pair.cid_b.raw().to_le_bytes());
    correct.extend_from_slice(&pair.cid_a.raw().to_le_bytes());
    inject_signaling(
        &mut pair.b,
        pair.now,
        pair.handle,
        &signal_command(0x06, 21, &correct),
    );
    let response = poll_pdu(&mut pair.b, &pair.cb, pair.now);
    assert_eq!(response[4], 0x07, "Disconnection Response");
    assert_eq!(response[5], 21);
    assert_eq!(
        u16::from_le_bytes([response[8], response[9]]),
        pair.cid_b.raw()
    );
    assert_eq!(
        u16::from_le_bytes([response[10], response[11]]),
        pair.cid_a.raw()
    );
    assert!(pair.b.l2cap_channel(pair.cid_b).is_none());
}

#[test]
fn disconnection_response_with_wrong_cids_is_silently_discarded() {
    let mut pair = open_pair(1024, true);

    pair.a.l2cap_disconnect(pair.cid_a).unwrap();
    let request = poll_pdu(&mut pair.a, &pair.ca, pair.now);
    assert_eq!(request[4], 0x06, "Disconnection Request");
    let identifier = request[5];
    let remote_cid = u16::from_le_bytes([request[8], request[9]]);
    let local_cid = u16::from_le_bytes([request[10], request[11]]);
    assert_eq!(remote_cid, pair.cid_b.raw());
    assert_eq!(local_cid, pair.cid_a.raw());

    // A response with either CID changed must not complete the transaction.
    for (destination_cid, source_cid) in [
        (remote_cid.wrapping_add(1), local_cid),
        (remote_cid, local_cid.wrapping_add(1)),
    ] {
        let mut wrong = Vec::new();
        wrong.extend_from_slice(&destination_cid.to_le_bytes());
        wrong.extend_from_slice(&source_cid.to_le_bytes());
        inject_signaling(
            &mut pair.a,
            pair.now,
            pair.handle,
            &signal_command(0x07, identifier, &wrong),
        );

        let events = drain(&mut pair.a);
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, TestEvent::Closed { .. })),
            "a mismatched response must be discarded: {events:?}"
        );
        assert_eq!(
            pair.a.l2cap_channel(pair.cid_a).map(|info| info.state),
            Some(ChannelState::WaitDisconnect),
            "the channel must stay in WaitDisconnect"
        );
        assert_eq!(pair.a.l2cap_protocol_errors(), 0);
    }

    // The matching response completes the transaction.
    let mut correct = Vec::new();
    correct.extend_from_slice(&remote_cid.to_le_bytes());
    correct.extend_from_slice(&local_cid.to_le_bytes());
    inject_signaling(
        &mut pair.a,
        pair.now,
        pair.handle,
        &signal_command(0x07, identifier, &correct),
    );
    let events = drain(&mut pair.a);
    assert!(
        events.iter().any(
            |event| matches!(event, TestEvent::Closed { cid, reason, .. } if *cid == pair.cid_a && *reason == Status::SUCCESS)
        ),
        "a matching response must close the channel: {events:?}"
    );
    assert!(pair.a.l2cap_channel(pair.cid_a).is_none());
    assert_eq!(pair.a.l2cap_protocol_errors(), 0);
}

#[test]
fn unknown_cid_in_disconnection_gets_a_command_reject() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(8).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain(&mut stack);

    let disconnect = signal_command(0x06, 10, &[0x42, 0x00, 0x40, 0x00]);
    let packet = l2cap_pdu(SIGNALING_CID, &disconnect);
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &packet)
        .unwrap();

    let response = poll_pdu(&mut stack, &controller, now);
    assert_eq!(
        &response[..8],
        &[0x0a, 0x00, 0x01, 0x00, 0x01, 10, 0x06, 0x00]
    );
    assert_eq!(&response[8..], &[0x02, 0x00, 0x42, 0x00, 0x40, 0x00]);
}

#[test]
fn connection_request_with_source_cid_zero_gets_invalid_source_cid() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(9).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain(&mut stack);
    stack
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::accepting(672),
        )
        .unwrap();

    let request = signal_command(0x02, 1, &[0x01, 0x10, 0x00, 0x00]);
    let packet = l2cap_pdu(SIGNALING_CID, &request);
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &packet)
        .unwrap();

    let response = poll_pdu(&mut stack, &controller, now);
    assert_eq!(&response[4..6], &[0x03, 1]);
    // Destination CID, source CID, result, status.
    assert_eq!(&response[8..12], &[0x00, 0x00, 0x00, 0x00]);
    assert_eq!(&response[12..14], &0x0006u16.to_le_bytes());
    assert_eq!(&response[14..16], &[0x00, 0x00]);
}

#[test]
fn oversized_signaling_frame_gets_mtu_exceeded_reject() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(11).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain(&mut stack);

    // 72 octets of Echo data push the C-frame past the local 64-octet MTU_sig.
    let oversized = signal_command(0x08, 0x2a, &[0u8; 72]);
    let packet = l2cap_pdu(SIGNALING_CID, &oversized);
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &packet)
        .unwrap();

    let response = poll_pdu(&mut stack, &controller, now);
    // L2CAP header (4) + signaling header (4): Command Reject, identifier
    // 0x2a, and a 4-octet reason payload.
    assert_eq!(
        &response[..8],
        &[0x08, 0x00, 0x01, 0x00, 0x01, 0x2a, 0x04, 0x00]
    );
    // Reason 0x0001 (signaling MTU exceeded) and Reason Data = local MTU_sig.
    assert_eq!(&response[8..10], &0x0001u16.to_le_bytes());
    assert_eq!(&response[10..12], &64u16.to_le_bytes());
}

#[test]
fn multi_command_signaling_frame_is_answered_in_full() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(12).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain(&mut stack);

    // One C-frame carrying eight minimum-size commands. The old four-slot TX
    // queue answered only the first four and dropped the rest.
    let mut frame = Vec::new();
    for identifier in 1..=8u8 {
        frame.extend_from_slice(&signal_command(0x08, identifier, &[identifier]));
    }
    inject_signaling(&mut stack, now, handle, &frame);

    for identifier in 1..=8u8 {
        let response = poll_pdu(&mut stack, &controller, now);
        assert_eq!(response[4], 0x09, "Echo Response");
        assert_eq!(response[5], identifier, "responses stay in order");
        assert_eq!(&response[8..], &[identifier], "echo data is returned");
    }
    assert!(stack.poll_acl(&mut [0u8; 1024]).is_none());
    assert_eq!(stack.l2cap_protocol_errors(), 0);
}

#[test]
fn multi_command_frame_is_answered_behind_a_local_request() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(13).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain(&mut stack);

    // The local Connection Request shares the signaling queue with the
    // responses to the peer's frame.
    stack
        .l2cap_connect(now, handle, bt_classic_core::Psm::new(PSM).unwrap())
        .unwrap();

    // A full 64-octet C-frame of 16 four-octet Echo Requests. With the local
    // request queued, the last command only fits once a slot frees, so it is
    // retained and resumed rather than dropped.
    let mut frame = Vec::new();
    for identifier in 1..=16u8 {
        frame.extend_from_slice(&signal_command(0x08, identifier, &[]));
    }
    inject_signaling(&mut stack, now, handle, &frame);

    let request = poll_pdu(&mut stack, &controller, now);
    assert_eq!(request[4], 0x02, "the local Connection Request goes first");
    for identifier in 1..=16u8 {
        let response = poll_pdu(&mut stack, &controller, now);
        assert_eq!(response[4], 0x09, "Echo Response {identifier}");
        assert_eq!(response[5], identifier, "responses stay in order");
    }
    assert!(stack.poll_acl(&mut [0u8; 1024]).is_none());
    assert_eq!(stack.l2cap_protocol_errors(), 0);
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
        Err(bt_core::Error::Malformed)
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
fn reserved_acl_boundary_flag_is_dropped_before_l2cap() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(1).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain(&mut stack);

    let echo = signal_command(0x08, 7, &[0xaa]);
    let packet = l2cap_pdu(SIGNALING_CID, &echo);
    stack
        .handle_acl_data(now, handle, PbFlag::Reserved, &packet)
        .unwrap();
    assert_eq!(stack.l2cap_protocol_errors(), 1);
    assert!(
        stack.poll_acl(&mut [0u8; 1024]).is_none(),
        "a reserved boundary flag must not produce a response"
    );

    // The dropped packet did not start an L2CAP reassembly.
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &packet)
        .unwrap();
    let response = poll_pdu(&mut stack, &controller, now);
    assert_eq!(&response[4..6], &[0x09, 7]);
}

#[test]
fn configure_response_applies_mtu_and_ertm_adjustments() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(11).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain(&mut stack);

    let segmented = bt_classic_core::SegmentedParams {
        fcs: false,
        ..Default::default()
    };
    stack
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::accepting_ertm(672, segmented, bt_classic_core::ErtmParams::new()),
        )
        .unwrap();
    let cid = stack
        .l2cap_connect(now, handle, bt_classic_core::Psm::new(PSM).unwrap())
        .unwrap();

    let connect = poll_pdu(&mut stack, &controller, now);
    let mut response_data = Vec::new();
    response_data.extend_from_slice(&0x0042u16.to_le_bytes()); // peer CID
    response_data.extend_from_slice(&cid.raw().to_le_bytes()); // our CID
    response_data.extend_from_slice(&0u16.to_le_bytes()); // result: success
    response_data.extend_from_slice(&0u16.to_le_bytes()); // status
    inject_signaling(
        &mut stack,
        now,
        handle,
        &signal_command(0x03, connect[5], &response_data),
    );

    // ERTM is only offered once the peer's feature mask is known.
    let query = poll_pdu(&mut stack, &controller, now);
    answer_feature_query(&mut stack, now, handle, &query);

    let configure = poll_pdu(&mut stack, &controller, now);
    assert_eq!(configure[4], 0x04, "expected a Configure Request");
    let mut response = Vec::new();
    response.extend_from_slice(&cid.raw().to_le_bytes()); // source CID
    response.extend_from_slice(&0u16.to_le_bytes()); // flags
    response.extend_from_slice(&0u16.to_le_bytes()); // result: success
    // MTU adjustment: 128 octets.
    response.extend_from_slice(&[0x01, 0x02, 0x80, 0x00]);
    // RFC: ERTM, TxWindow 2, MaxTransmit 1, 200 ms, 12000 ms, MPS 128.
    response.extend_from_slice(&[
        0x04, 0x09, 0x03, 0x02, 0x01, 0xc8, 0x00, 0xe0, 0x2e, 0x80, 0x00,
    ]);
    // FCS enabled.
    response.extend_from_slice(&[0x05, 0x01, 0x01]);
    inject_signaling(
        &mut stack,
        now,
        handle,
        &signal_command(0x05, configure[5], &response),
    );

    let info = stack.l2cap_channel(cid).unwrap();
    assert_eq!(info.local_mtu, 128);
    // The response FCS option is channel-wide, so it enables FCS even though
    // the local request had it off.
    assert!(info.segmented.expect("local segmentation parameters").fcs);
}

#[test]
fn configuration_rejection_closes_the_channel() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(5).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain(&mut stack);

    let cid = stack
        .l2cap_connect(now, handle, bt_classic_core::Psm::new(PSM).unwrap())
        .unwrap();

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

    // The stack now sends a Configure Request; reject it. The default channel
    // accepts both modes, so the stack retries once in ERTM after querying the
    // peer's Extended Feature Mask.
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

    let query = poll_pdu(&mut stack, &controller, now);
    answer_feature_query(&mut stack, now, handle, &query);

    let retry = poll_pdu(&mut stack, &controller, now);
    assert_eq!(retry[4], 0x04, "expected a replacement Configure Request");
    assert_eq!(retry[16], 0x04, "expected the RFC option in the ERTM retry");
    let retry_id = retry[5];
    let response = signal_command(0x05, retry_id, &configure_response);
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

/// Opens an inbound channel through auto-accept and consumes the Connection
/// Response and local Configure Request, returning the local CID.
fn accepted_inbound(
    controller: &FakeController,
    now: Instant,
    link_id: u16,
) -> (DefaultHost, ConnHandle, u16) {
    let mut stack = initialized(controller, now);
    let handle = ConnHandle::new(link_id).unwrap();
    establish_link(&mut stack, controller, now, handle, PEER_A);
    drain(&mut stack);
    stack
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::accepting(672),
        )
        .unwrap();

    let psm = PSM.to_le_bytes();
    inject_signaling(
        &mut stack,
        now,
        handle,
        &signal_command(0x02, 1, &[psm[0], psm[1], 0x42, 0x00]),
    );
    let connection_response = poll_pdu(&mut stack, controller, now);
    assert_eq!(
        connection_response[4], 0x03,
        "expected a Connection Response"
    );
    let local_cid = u16::from_le_bytes([connection_response[8], connection_response[9]]);
    let configure_request = poll_pdu(&mut stack, controller, now);
    assert_eq!(
        configure_request[4], 0x04,
        "expected the local Configure Request"
    );
    (stack, handle, local_cid)
}

#[test]
fn negative_configure_response_proposes_acceptable_values() {
    let now = Instant::from_micros(0);

    // A rejected MTU is answered with the local receive MTU (>= 48), not the
    // peer's below-minimum value (§7.1.4 rule 2, §5.1).
    {
        let controller = FakeController::default();
        let (mut stack, handle, local_cid) = accepted_inbound(&controller, now, 12);
        drain(&mut stack);

        let mut request = Vec::new();
        request.extend_from_slice(&local_cid.to_le_bytes());
        request.extend_from_slice(&0u16.to_le_bytes());
        request.extend_from_slice(&[0x01, 0x02, 32, 0]); // MTU 32 < 48
        inject_signaling(&mut stack, now, handle, &signal_command(0x04, 21, &request));

        let response = poll_pdu(&mut stack, &controller, now);
        assert_eq!(
            &response[4..6],
            &[0x05, 21],
            "expected a Configure Response"
        );
        assert_eq!(
            &response[12..14],
            &[0x01, 0x00],
            "result must be unacceptable parameters"
        );
        let options = &response[14..];
        assert_eq!(&options[..2], &[0x01, 0x02], "expected an MTU proposal");
        let proposed = u16::from_le_bytes([options[2], options[3]]);
        assert!(
            proposed >= 48,
            "proposed MTU {proposed} is below the minimum"
        );
        assert_ne!(proposed, 32, "the response echoed the rejected MTU");
        // The accepted peer channel stays configurable for a retry.
        assert_eq!(
            stack
                .l2cap_channel(ChannelId::new(local_cid).unwrap())
                .map(|info| info.state),
            Some(ChannelState::Config)
        );
    }

    // A rejected mode is answered with the local desired mode (§5.4 part two).
    {
        let controller = FakeController::default();
        let (mut stack, handle, local_cid) = accepted_inbound(&controller, now, 13);
        drain(&mut stack);

        let mut request = Vec::new();
        request.extend_from_slice(&local_cid.to_le_bytes());
        request.extend_from_slice(&0u16.to_le_bytes());
        // Retransmission and Flow Control option with unsupported mode 0x01.
        request.extend_from_slice(&[0x04, 0x09, 0x01, 0, 0, 0, 0, 0, 0, 0, 0]);
        inject_signaling(&mut stack, now, handle, &signal_command(0x04, 22, &request));

        let response = poll_pdu(&mut stack, &controller, now);
        assert_eq!(&response[4..6], &[0x05, 22]);
        assert_eq!(
            &response[12..14],
            &[0x01, 0x00],
            "result must be unacceptable parameters"
        );
        let options = &response[14..];
        assert_eq!(&options[..2], &[0x04, 0x09], "expected an RFC proposal");
        // The local channel prefers Basic mode, so the proposal is mode 0x00.
        assert_eq!(options[2], 0x00, "proposal must carry the local mode");
        assert_ne!(options[2], 0x01, "the response echoed the rejected mode");
    }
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
    // ERTM (bit 3) + Streaming (bit 4) + FCS (bit 5) + Fixed Channels over BR/EDR (bit 7).
    assert_eq!(&extended[12..16], &[0xb8, 0x00, 0x00, 0x00]);

    inject_signaling(
        &mut stack,
        now,
        handle,
        &signal_command(0x0a, 3, &[0x03, 0x00]),
    );
    let fixed = poll_pdu(&mut stack, &controller, now);
    // Command code 0x0b, identifier 3, 12-octet data (2 type + 2 result +
    // 8-octet Fixed Channels mask).
    assert_eq!(&fixed[4..8], &[0x0b, 3, 0x0c, 0x00]);
    assert_eq!(&fixed[8..10], &[0x03, 0x00]); // info type
    assert_eq!(&fixed[10..12], &[0x00, 0x00]); // success
    // Fixed Channels Supported: bit 1 is the mandatory signaling channel;
    // bit 0 (null identifier) must be clear (Core Vol 3 Part A, Table 4.13).
    assert_eq!(
        &fixed[12..20],
        &[0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
    );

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

    let cid = stack
        .l2cap_connect(now, handle, bt_classic_core::Psm::new(PSM).unwrap())
        .unwrap();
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
fn disconnect_during_configuration_sends_disconnection_request() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(10).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain(&mut stack);

    let cid = stack
        .l2cap_connect(now, handle, bt_classic_core::Psm::new(PSM).unwrap())
        .unwrap();
    let connect = poll_pdu(&mut stack, &controller, now);
    assert_eq!(connect[4], 0x02, "Connection Request");

    // The peer accepts, which moves the channel into CONFIG and makes our
    // Configure Request outstanding.
    let mut response = Vec::new();
    response.extend_from_slice(&0x0042u16.to_le_bytes()); // peer's channel
    response.extend_from_slice(&cid.raw().to_le_bytes()); // local channel
    response.extend_from_slice(&0u16.to_le_bytes()); // success
    response.extend_from_slice(&0u16.to_le_bytes());
    inject_signaling(
        &mut stack,
        now,
        handle,
        &signal_command(0x03, connect[5], &response),
    );
    let configure = poll_pdu(&mut stack, &controller, now);
    assert_eq!(configure[4], 0x04, "Configure Request");
    assert_eq!(
        stack.l2cap_channel(cid).map(|info| info.state),
        Some(ChannelState::Config)
    );

    // §6.1.4 Table 6.6: closing in CONFIG sends a Disconnection Request rather
    // than dropping the channel locally. The request is deferred behind the
    // outstanding Configure transaction.
    stack.l2cap_disconnect(cid).unwrap();
    let events = drain(&mut stack);
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, TestEvent::Closed { .. })),
        "CONFIG disconnect must not close locally: {events:?}"
    );
    assert_eq!(
        stack.l2cap_channel(cid).map(|info| info.state),
        Some(ChannelState::WaitDisconnect)
    );

    // Answer the Configure Request; the deferred Disconnection Request follows.
    // A Configure Response carries Source CID, Flags, and Result.
    let mut configure_ok = Vec::new();
    configure_ok.extend_from_slice(&cid.raw().to_le_bytes());
    configure_ok.extend_from_slice(&0u16.to_le_bytes()); // flags
    configure_ok.extend_from_slice(&0u16.to_le_bytes()); // success
    inject_signaling(
        &mut stack,
        now,
        handle,
        &signal_command(0x05, configure[5], &configure_ok),
    );
    let disconnect = poll_pdu(&mut stack, &controller, now);
    assert_eq!(disconnect[4], 0x06, "Disconnection Request");
    assert_eq!(u16::from_le_bytes([disconnect[8], disconnect[9]]), 0x0042);
    assert_eq!(
        u16::from_le_bytes([disconnect[10], disconnect[11]]),
        cid.raw()
    );

    // The peer's response closes the channel exactly once.
    let mut answer = Vec::new();
    answer.extend_from_slice(&disconnect[8..12]);
    inject_signaling(
        &mut stack,
        now,
        handle,
        &signal_command(0x07, disconnect[5], &answer),
    );
    let events = drain(&mut stack);
    assert_eq!(
        events
            .iter()
            .filter(
                |event| matches!(event, TestEvent::Closed { cid: closed, .. } if *closed == cid)
            )
            .count(),
        1,
        "expected exactly one closure: {events:?}"
    );
    assert!(stack.l2cap_channel(cid).is_none());
}

#[test]
fn inbound_waiting_channel_can_be_disconnected() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(8).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain(&mut stack);
    stack
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::manual(672),
        )
        .unwrap();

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
    stack
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::manual(672),
        )
        .unwrap();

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

    // The manual policy answered the request with Pending before the
    // application decides.
    let pending = poll_pdu(&mut stack, &controller, now);
    assert_eq!(&pending[4..8], &[0x03, 1, 0x08, 0x00]);
    assert_eq!(&pending[12..14], &[0x01, 0x00]); // Pending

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
fn inbound_security_request_is_pending_then_accepted() {
    let mut pair = LinkPair::new(672);
    let psm = bt_classic_core::Psm::new(PSM).unwrap();
    pair.b
        .register_psm(
            psm,
            PsmPolicy::accepting(672).with_security(SecurityRequirements::encrypted()),
        )
        .unwrap();

    let cid_a = pair.a.l2cap_connect(pair.now, pair.handle, psm).unwrap();

    // Deliver the Connection Request and check the responder's answer.
    let request = pair.poll_pdu(true).expect("connection request");
    pair.deliver(true, request);

    let mut security_required = false;
    while let Some(event) = pair.b.poll_event() {
        if matches!(event, Event::SecurityRequired { psm: event_psm, .. } if event_psm == PSM) {
            security_required = true;
        }
    }
    assert!(security_required, "responder did not request security");

    let pending = pair.poll_pdu(false).expect("pending response");
    assert_eq!(&pending.2[4..6], &[0x03, 0x01]); // Connection Response, identifier 1
    assert_eq!(&pending.2[12..14], &0x0001u16.to_le_bytes()); // Pending
    pair.deliver(false, pending);
    assert_eq!(
        pair.a.l2cap_channel(cid_a).map(|channel| channel.state),
        Some(ChannelState::WaitConnectRsp)
    );

    // Securing the responder's link resolves the held request.
    pair.cb
        .authentication_complete(&mut pair.b, pair.now, Status::SUCCESS, pair.handle);
    pair.cb.encryption_change_v2(
        &mut pair.b,
        pair.now,
        Status::SUCCESS,
        pair.handle,
        EncryptionEnabled::OnAesCcm,
        16,
    );
    while pair.b.poll_event().is_some() {}

    let success = pair.poll_pdu(false).expect("success response");
    assert_eq!(&success.2[4..6], &[0x03, 0x01]);
    assert_eq!(&success.2[12..14], &0x0000u16.to_le_bytes()); // Success
    pair.deliver(false, success);

    pair.pump();
    assert_eq!(
        pair.a.l2cap_channel(cid_a).map(|channel| channel.state),
        Some(ChannelState::Open)
    );
    let cid_b = pair
        .b
        .l2cap_channels()
        .find_map(|channel| (channel.psm == PSM).then_some(channel.local_cid))
        .expect("responder channel");
    assert_eq!(
        pair.b.l2cap_channel(cid_b).map(|channel| channel.state),
        Some(ChannelState::Open)
    );
    while pair.a.poll_event().is_some() {}
    while pair.b.poll_event().is_some() {}
}

#[test]
fn pending_connection_response_uses_extended_rtx() {
    let mut pair = LinkPair::new(672);
    pair.b
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::manual(672),
        )
        .unwrap();

    let cid = pair
        .a
        .l2cap_connect(
            pair.now,
            pair.handle,
            bt_classic_core::Psm::new(PSM).unwrap(),
        )
        .unwrap();
    pair.pump();

    let request_cid = drain(&mut pair.b)
        .into_iter()
        .find_map(|event| match event {
            TestEvent::Request { cid, .. } => Some(cid),
            _ => None,
        })
        .expect("responder did not report the connection request");

    // Hold the request with a Pending response.
    pair.b
        .l2cap_reject(request_cid, bt_classic_core::ConnectionResult::Pending)
        .unwrap();
    pair.pump();

    // ERTX (300 s default) guards the pending channel, not RTX (30 s).
    let pending_deadline = pair.a.next_deadline().expect("pending deadline");
    assert_eq!(
        pending_deadline.elapsed_since(pair.now),
        bt_core::Duration::from_secs(300)
    );
    assert_eq!(
        pair.a.l2cap_channel(cid).map(|channel| channel.state),
        Some(ChannelState::WaitConnectRsp)
    );

    // A conformant peer may take almost a minute to resolve the pending
    // connection; the channel must survive the old 30 s RTX deadline.
    let after_59 = pair.now.wrapping_add(bt_core::Duration::from_secs(59));
    pair.a.handle_timeout(after_59);
    assert_eq!(
        pair.a.l2cap_channel(cid).map(|channel| channel.state),
        Some(ChannelState::WaitConnectRsp),
        "pending channel was torn down by RTX"
    );

    // Resolve the pending connection just after 60 s and open normally.
    pair.now = after_59.wrapping_add(bt_core::Duration::from_secs(1));
    pair.b.handle_timeout(pair.now);
    pair.b.l2cap_accept(request_cid).unwrap();
    pair.pump();

    assert_eq!(
        pair.a.l2cap_channel(cid).map(|channel| channel.state),
        Some(ChannelState::Open)
    );
}

#[test]
fn l2cap_timeout_closes_the_channel() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = HostConfig {
        l2cap_rtx: bt_core::Duration::from_secs(1),
        ..HostConfig::default()
    };
    let mut stack = DefaultHost::new(config);
    stack.init(now);
    controller.run_until_ready(&mut stack, now).unwrap();
    let handle = ConnHandle::new(10).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain(&mut stack);

    let cid = stack
        .l2cap_connect(now, handle, bt_classic_core::Psm::new(PSM).unwrap())
        .unwrap();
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

#[test]
fn repeated_overruns_close_the_channel() {
    let mut pair = open_pair(1024, true);

    // The first SDU fills the peer's single receive slot; the rest are dropped
    // until the overrun limit closes the channel.
    for value in 0..=RX_OVERRUN_LIMIT {
        pair.a.l2cap_send(pair.cid_a, &[value]).unwrap();
        pump(&mut pair.a, &pair.ca, &mut pair.b, &pair.cb, pair.now);
    }

    let events = drain(&mut pair.b);
    assert!(
        events
            .iter()
            .any(|event| matches!(event, TestEvent::Overrun { .. })),
        "overruns were not reported: {events:?}"
    );
    assert!(
        events.iter().any(|event| matches!(
            event,
            TestEvent::Closed {
                cid,
                reason: Status::HOST_RX_OVERRUN,
                ..
            } if *cid == pair.cid_b
        )),
        "the channel was not closed with the overrun reason: {events:?}"
    );
    assert_eq!(pair.b.l2cap_channel(pair.cid_b), None);
}

#[test]
fn actions_are_rejected_on_a_foreign_channel() {
    let now = Instant::from_micros(0);
    let mut ca = FakeController::default();
    let mut cb = FakeController::default();
    ca.acl_mtu = 672;
    cb.acl_mtu = 672;

    let mut a = initialized(&ca, now);
    let mut b = initialized(&cb, now);
    let handle = ConnHandle::new(1).unwrap();
    establish_link(&mut a, &ca, now, handle, PEER_A);
    establish_link(&mut b, &cb, now, handle, PEER_B);

    let owner = OwnerId::new(1);
    b.register_psm(
        bt_classic_core::Psm::new(PSM).unwrap(),
        PsmPolicy::accepting(672),
    )
    .unwrap();
    b.set_psm_owner(bt_classic_core::Psm::new(PSM).unwrap(), owner)
        .unwrap();

    let _ = a
        .l2cap_connect(now, handle, bt_classic_core::Psm::new(PSM).unwrap())
        .unwrap();
    pump(&mut a, &ca, &mut b, &cb, now);

    let cid_b = loop {
        match b.poll_event() {
            Some(Event::L2capChannelOpened { cid, .. }) => break cid,
            Some(_) => continue,
            None => panic!("responder did not report an opened channel"),
        }
    };
    while a.poll_event().is_some() {}

    let mut pending = PendingActions::default();
    let foreign = OwnerId::new(2);
    assert_eq!(
        L2capAction::Send {
            cid: cid_b,
            data: &[1],
        }
        .apply_for(foreign, &mut b, now, &mut pending),
        Err(Error::NotOwner)
    );
    assert_eq!(
        L2capAction::Disconnect { cid: cid_b }.apply_for(foreign, &mut b, now, &mut pending),
        Err(Error::NotOwner)
    );
    // The ownerless shorthand is not a wildcard on an owned channel.
    assert_eq!(
        L2capAction::Send {
            cid: cid_b,
            data: &[1],
        }
        .apply(&mut b, now, &mut pending),
        Err(Error::NotOwner)
    );

    L2capAction::Send {
        cid: cid_b,
        data: &[1],
    }
    .apply_for(owner, &mut b, now, &mut pending)
    .unwrap();
}

#[test]
fn accepting_an_unowned_request_claims_it_for_the_action_owner() {
    let now = Instant::from_micros(0);
    let mut ca = FakeController::default();
    let mut cb = FakeController::default();
    ca.acl_mtu = 672;
    cb.acl_mtu = 672;

    let mut a = initialized(&ca, now);
    let mut b = initialized(&cb, now);
    let handle = ConnHandle::new(1).unwrap();
    establish_link(&mut a, &ca, now, handle, PEER_A);
    establish_link(&mut b, &cb, now, handle, PEER_B);

    b.register_psm(
        bt_classic_core::Psm::new(PSM).unwrap(),
        PsmPolicy::manual(672),
    )
    .unwrap();
    let _ = a
        .l2cap_connect(now, handle, bt_classic_core::Psm::new(PSM).unwrap())
        .unwrap();
    pump(&mut a, &ca, &mut b, &cb, now);

    let cid_b = loop {
        match b.poll_event() {
            Some(Event::L2capChannelRequest { cid, .. }) => break cid,
            Some(_) => continue,
            None => panic!("responder did not report a channel request"),
        }
    };
    assert_eq!(b.l2cap_owner(cid_b), Some(OwnerId::UNOWNED));

    let owner = OwnerId::new(4);
    let mut pending = PendingActions::default();
    L2capAction::Accept {
        cid: cid_b,
        params: L2capChannelParams::basic(672),
    }
    .apply_for(owner, &mut b, now, &mut pending)
    .unwrap();
    assert_eq!(b.l2cap_owner(cid_b), Some(owner));

    pump(&mut a, &ca, &mut b, &cb, now);
    assert_eq!(
        L2capAction::Disconnect { cid: cid_b }.apply_for(
            OwnerId::new(5),
            &mut b,
            now,
            &mut pending
        ),
        Err(Error::NotOwner)
    );
}

#[test]
fn channel_events_carry_the_psm_owner() {
    let now = Instant::from_micros(0);
    let mut ca = FakeController::default();
    let mut cb = FakeController::default();
    ca.acl_mtu = 672;
    cb.acl_mtu = 672;

    let mut a = initialized(&ca, now);
    let mut b = initialized(&cb, now);
    let handle = ConnHandle::new(1).unwrap();
    establish_link(&mut a, &ca, now, handle, PEER_A);
    establish_link(&mut b, &cb, now, handle, PEER_B);

    let owner = OwnerId::new(7);
    b.register_psm(
        bt_classic_core::Psm::new(PSM).unwrap(),
        PsmPolicy::accepting(672),
    )
    .unwrap();
    b.set_psm_owner(bt_classic_core::Psm::new(PSM).unwrap(), owner)
        .unwrap();

    let _ = a
        .l2cap_connect(now, handle, bt_classic_core::Psm::new(PSM).unwrap())
        .unwrap();
    pump(&mut a, &ca, &mut b, &cb, now);

    let mut saw_opened = false;
    while let Some(routed) = b.poll_routed_event() {
        match &routed.event {
            Event::L2capChannelRequest { psm, .. } | Event::L2capChannelOpened { psm, .. }
                if *psm == PSM =>
            {
                assert_eq!(routed.owner, Some(owner));
                if matches!(&routed.event, Event::L2capChannelOpened { .. }) {
                    saw_opened = true;
                }
            }
            _ => {}
        }
    }
    assert!(saw_opened, "responder did not report an opened channel");

    // The initiator never registered an owner for the PSM, so its outbound
    // channel is reported as a broadcast event.
    let mut saw_initiator_opened = false;
    while let Some(routed) = a.poll_routed_event() {
        if matches!(&routed.event, Event::L2capChannelOpened { psm, .. } if *psm == PSM) {
            assert_eq!(routed.owner, None);
            saw_initiator_opened = true;
        }
    }
    assert!(
        saw_initiator_opened,
        "initiator did not report an opened channel"
    );
}

#[test]
fn data_after_config_response_is_buffered_and_delivered_on_open() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(21).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain(&mut stack);

    let cid = stack
        .l2cap_connect(now, handle, bt_classic_core::Psm::new(PSM).unwrap())
        .unwrap();

    // Complete the connection: peer destination CID, our source CID, success.
    let connect = poll_pdu(&mut stack, &controller, now);
    let mut response_data = Vec::new();
    response_data.extend_from_slice(&0x0042u16.to_le_bytes());
    response_data.extend_from_slice(&cid.raw().to_le_bytes());
    response_data.extend_from_slice(&0u16.to_le_bytes());
    response_data.extend_from_slice(&0u16.to_le_bytes());
    inject_signaling(
        &mut stack,
        now,
        handle,
        &signal_command(0x03, connect[5], &response_data),
    );

    // Accept our own Configure Request but withhold the peer's Configure
    // Request, so the channel is still in CONFIG when data arrives.
    let configure = poll_pdu(&mut stack, &controller, now);
    let mut configure_response = Vec::new();
    configure_response.extend_from_slice(&cid.raw().to_le_bytes()); // source CID
    configure_response.extend_from_slice(&0u16.to_le_bytes()); // flags
    configure_response.extend_from_slice(&0u16.to_le_bytes()); // result: success
    inject_signaling(
        &mut stack,
        now,
        handle,
        &signal_command(0x05, configure[5], &configure_response),
    );
    assert_eq!(
        stack.l2cap_channel(cid).map(|info| info.state),
        Some(ChannelState::Config)
    );

    // The peer starts sending immediately after its Configure Response,
    // before the channel has completed configuration. This must not tear the
    // channel down or report an error.
    let payload = [0xde, 0xad, 0xbe, 0xef];
    stack
        .handle_acl_data(
            now,
            handle,
            PbFlag::Complete,
            &l2cap_pdu(cid.raw(), &payload),
        )
        .unwrap();

    let events = drain(&mut stack);
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, TestEvent::Closed { .. })),
        "data in CONFIG closed the channel: {events:?}"
    );
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, TestEvent::Overrun { .. })),
        "data in CONFIG raised an overrun: {events:?}"
    );
    assert_eq!(
        stack.l2cap_channel(cid).map(|info| info.state),
        Some(ChannelState::Config),
        "the channel must remain configured"
    );

    // The peer's Configure Request completes configuration. The buffered SDU
    // must be delivered with the opened channel.
    let mut request = Vec::new();
    request.extend_from_slice(&cid.raw().to_le_bytes());
    request.extend_from_slice(&0u16.to_le_bytes()); // flags
    inject_signaling(&mut stack, now, handle, &signal_command(0x04, 31, &request));

    let events = drain(&mut stack);
    assert!(
        events
            .iter()
            .any(|event| matches!(event, TestEvent::Opened { cid: opened, .. } if *opened == cid)),
        "channel did not open: {events:?}"
    );
    let received = events
        .iter()
        .find_map(|event| match event {
            TestEvent::Data {
                cid: received_cid,
                data,
                ..
            } if *received_cid == cid => Some(data.clone()),
            _ => None,
        })
        .expect("the SDU buffered in CONFIG was not delivered on open");
    assert_eq!(received, payload);
    assert_eq!(
        stack.l2cap_channel(cid).map(|info| info.state),
        Some(ChannelState::Open)
    );
}

/// A peer Configure Request split over two fragments (C=1 then C=0) is
/// reassembled: each fragment is answered with the matching C bit, only the
/// final fragment supplies the options, and the channel opens once both
/// directions are configured.
#[test]
fn fragmented_configure_request_is_reassembled_before_opening() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(20).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain(&mut stack);
    stack
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::accepting(672),
        )
        .unwrap();

    let psm = PSM.to_le_bytes();
    inject_signaling(
        &mut stack,
        now,
        handle,
        &signal_command(0x02, 1, &[psm[0], psm[1], 0x42, 0x00]),
    );
    let connection_response = poll_pdu(&mut stack, &controller, now);
    assert_eq!(connection_response[4], 0x03);
    let local_cid = u16::from_le_bytes([connection_response[8], connection_response[9]]);
    let configure_request = poll_pdu(&mut stack, &controller, now);
    assert_eq!(configure_request[4], 0x04);
    let configure_request_id = configure_request[5];

    // First fragment: MTU 128, continuation set.
    let mut fragment = Vec::new();
    fragment.extend_from_slice(&local_cid.to_le_bytes());
    fragment.extend_from_slice(&1u16.to_le_bytes());
    fragment.extend_from_slice(&[0x01, 0x02, 0x80, 0x00]);
    inject_signaling(&mut stack, now, handle, &signal_command(0x04, 2, &fragment));

    let response = poll_pdu(&mut stack, &controller, now);
    assert_eq!(response[4], 0x05, "expected a Configure Response");
    assert_eq!(
        u16::from_le_bytes([response[10], response[11]]),
        0x0001,
        "the response must mirror C=1"
    );
    assert_eq!(u16::from_le_bytes([response[12], response[13]]), 0);
    let info = stack
        .l2cap_channel(ChannelId::new(local_cid).unwrap())
        .unwrap();
    assert_eq!(info.remote_mtu, None, "C=1 must not apply the options yet");
    assert_eq!(info.state, ChannelState::Config);

    // Second fragment: flush timeout, continuation cleared.
    let mut fragment = Vec::new();
    fragment.extend_from_slice(&local_cid.to_le_bytes());
    fragment.extend_from_slice(&0u16.to_le_bytes());
    fragment.extend_from_slice(&[0x02, 0x02, 0xf4, 0x01]);
    inject_signaling(&mut stack, now, handle, &signal_command(0x04, 3, &fragment));

    let response = poll_pdu(&mut stack, &controller, now);
    assert_eq!(response[4], 0x05);
    assert_eq!(
        u16::from_le_bytes([response[10], response[11]]),
        0,
        "the final response must mirror C=0"
    );
    assert_eq!(u16::from_le_bytes([response[12], response[13]]), 0);
    let info = stack
        .l2cap_channel(ChannelId::new(local_cid).unwrap())
        .unwrap();
    assert_eq!(
        info.remote_mtu,
        Some(128),
        "the first fragment's MTU is joined"
    );
    assert_eq!(info.state, ChannelState::Config);

    // Our own Configure Request still needs an answer; once it arrives the
    // reassembled peer configuration and the local one complete together.
    let mut acceptance = Vec::new();
    acceptance.extend_from_slice(&local_cid.to_le_bytes());
    acceptance.extend_from_slice(&0u16.to_le_bytes());
    acceptance.extend_from_slice(&0u16.to_le_bytes());
    inject_signaling(
        &mut stack,
        now,
        handle,
        &signal_command(0x05, configure_request_id, &acceptance),
    );

    let events = drain(&mut stack);
    assert!(
        events
            .iter()
            .any(|event| matches!(event, TestEvent::Opened { cid, .. } if *cid == ChannelId::new(local_cid).unwrap())),
        "the reassembled channel did not open: {events:?}"
    );
}

/// A peer Configure Response split over a C=1 fragment and a final C=0
/// fragment keeps the transaction alive: the stack emits a null-option
/// Configure Request and only applies the joined options on the final response.
#[test]
fn fragmented_configure_response_keeps_the_transaction_alive() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(21).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain(&mut stack);
    stack
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::accepting(672),
        )
        .unwrap();

    let cid = stack
        .l2cap_connect(now, handle, bt_classic_core::Psm::new(PSM).unwrap())
        .unwrap();
    let connect = poll_pdu(&mut stack, &controller, now);
    let mut response = Vec::new();
    response.extend_from_slice(&0x0042u16.to_le_bytes());
    response.extend_from_slice(&cid.raw().to_le_bytes());
    response.extend_from_slice(&0u16.to_le_bytes());
    response.extend_from_slice(&0u16.to_le_bytes());
    inject_signaling(
        &mut stack,
        now,
        handle,
        &signal_command(0x03, connect[5], &response),
    );

    let configure = poll_pdu(&mut stack, &controller, now);
    assert_eq!(configure[4], 0x04);
    let configure_id = configure[5];

    // C=1 response with an MTU adjustment.
    let mut response = Vec::new();
    response.extend_from_slice(&cid.raw().to_le_bytes());
    response.extend_from_slice(&1u16.to_le_bytes());
    response.extend_from_slice(&0u16.to_le_bytes());
    response.extend_from_slice(&[0x01, 0x02, 0x40, 0x00]);
    inject_signaling(
        &mut stack,
        now,
        handle,
        &signal_command(0x05, configure_id, &response),
    );

    let follow_up = poll_pdu(&mut stack, &controller, now);
    assert_eq!(
        follow_up[4], 0x04,
        "a C=1 response must be followed by a null-option Configure Request"
    );
    assert_eq!(
        u16::from_le_bytes([follow_up[6], follow_up[7]]),
        4,
        "the follow-up carries only DCID and flags"
    );
    assert_eq!(
        u16::from_le_bytes([follow_up[10], follow_up[11]]),
        0,
        "the null-option follow-up has C=0"
    );
    let info = stack.l2cap_channel(cid).unwrap();
    assert_eq!(info.state, ChannelState::Config);
    assert_eq!(
        info.local_mtu, 672,
        "the C=1 options must not be applied yet"
    );

    // Final C=0 response completes the local transaction.
    let mut response = Vec::new();
    response.extend_from_slice(&cid.raw().to_le_bytes());
    response.extend_from_slice(&0u16.to_le_bytes());
    response.extend_from_slice(&0u16.to_le_bytes());
    inject_signaling(
        &mut stack,
        now,
        handle,
        &signal_command(0x05, follow_up[5], &response),
    );

    let info = stack.l2cap_channel(cid).unwrap();
    assert_eq!(
        info.local_mtu, 64,
        "the joined response options are applied on the final fragment"
    );
    assert_eq!(info.state, ChannelState::Config);
}

/// §4.5/§7.1.3: a Pending Configure Response keeps the request alive under
/// ERTX, capped by the §7.1.4 120 s configuration bound. The channel opens only
/// once the final response (same identifier) arrives, and a duplicate final
/// response must not open it a second time.
#[test]
fn pending_configure_response_waits_for_the_final_response() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(21).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain(&mut stack);

    let cid = stack
        .l2cap_connect(now, handle, bt_classic_core::Psm::new(PSM).unwrap())
        .unwrap();
    let connect = poll_pdu(&mut stack, &controller, now);
    let mut response = Vec::new();
    response.extend_from_slice(&0x0042u16.to_le_bytes());
    response.extend_from_slice(&cid.raw().to_le_bytes());
    response.extend_from_slice(&0u16.to_le_bytes());
    response.extend_from_slice(&0u16.to_le_bytes());
    inject_signaling(
        &mut stack,
        now,
        handle,
        &signal_command(0x03, connect[5], &response),
    );

    let configure = poll_pdu(&mut stack, &controller, now);
    assert_eq!(configure[4], 0x04);
    let configure_id = configure[5];

    // The peer answers Pending while its Controller arbitrates the QoS.
    let pending = |result: u16| {
        let mut response = Vec::new();
        response.extend_from_slice(&cid.raw().to_le_bytes());
        response.extend_from_slice(&0u16.to_le_bytes());
        response.extend_from_slice(&result.to_le_bytes());
        response
    };
    inject_signaling(
        &mut stack,
        now,
        handle,
        &signal_command(0x05, configure_id, &pending(0x0004)),
    );

    assert_eq!(
        stack.l2cap_channel(cid).map(|info| info.state),
        Some(ChannelState::Config),
        "a Pending response must not open the channel"
    );
    let pending_deadline = stack.next_deadline().expect("pending deadline");
    assert_eq!(
        pending_deadline.elapsed_since(now),
        bt_core::Duration::from_secs(120),
        "a Pending Configure Response must use ERTX without exceeding the 120 s bound"
    );

    // 59 s later the transaction is still alive; the 30 s RTX would have closed
    // it. The final response then arrives for the same identifier.
    let after_59 = now.wrapping_add(bt_core::Duration::from_secs(59));
    stack.handle_timeout(after_59);
    assert_eq!(
        stack.l2cap_channel(cid).map(|info| info.state),
        Some(ChannelState::Config),
        "the pending configuration was torn down by RTX"
    );
    inject_signaling(
        &mut stack,
        after_59,
        handle,
        &signal_command(0x05, configure_id, &pending(0x0000)),
    );

    // The local direction is configured; the peer's Configure Request is still
    // missing, so the channel is not open yet.
    assert_eq!(
        stack.l2cap_channel(cid).map(|info| info.state),
        Some(ChannelState::Config)
    );

    let mut request = Vec::new();
    request.extend_from_slice(&cid.raw().to_le_bytes());
    request.extend_from_slice(&0u16.to_le_bytes());
    inject_signaling(
        &mut stack,
        after_59,
        handle,
        &signal_command(0x04, 31, &request),
    );

    let events = drain(&mut stack);
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, TestEvent::Opened { .. }))
            .count(),
        1,
        "the channel must open exactly once: {events:?}"
    );
    assert_eq!(
        stack.l2cap_channel(cid).map(|info| info.state),
        Some(ChannelState::Open)
    );

    // A duplicate final response is not a second open and does not close the
    // channel.
    inject_signaling(
        &mut stack,
        after_59,
        handle,
        &signal_command(0x05, configure_id, &pending(0x0000)),
    );
    let events = drain(&mut stack);
    assert!(
        events.is_empty(),
        "a duplicate response must be ignored: {events:?}"
    );
    assert_eq!(
        stack.l2cap_channel(cid).map(|info| info.state),
        Some(ChannelState::Open)
    );
}

/// Vol 3 Part A §6.1.5 Table 6.7: an acceptable Configure Request on an OPEN
/// channel starts a reconfiguration. The stack answers it, sends the reverse
/// Configure Request for the other direction, and only returns to OPEN (as
/// `L2capChannelReconfigured`, not a second `L2capChannelOpened`) once both
/// directions are configured. The new peer MTU is applied.
#[test]
fn peer_initiated_reconfiguration_reopens_with_new_mtu() {
    let mut pair = open_pair(1024, true);
    let cid_a = pair.cid_a;

    let mut request = Vec::new();
    request.extend_from_slice(&cid_a.raw().to_le_bytes());
    request.extend_from_slice(&0u16.to_le_bytes());
    request.extend_from_slice(&[0x01, 0x02]); // MTU option
    request.extend_from_slice(&512u16.to_le_bytes());
    inject_signaling(
        &mut pair.a,
        pair.now,
        pair.handle,
        &signal_command(0x04, 40, &request),
    );

    let events = drain(&mut pair.a);
    assert!(
        events
            .iter()
            .any(|event| matches!(event, TestEvent::Reconfiguring { cid, mtu } if *cid == cid_a && *mtu == 512)),
        "the peer request did not start a reconfiguration: {events:?}"
    );
    assert!(
        events
            .iter()
            .all(|event| !matches!(event, TestEvent::Opened { .. } | TestEvent::Closed { .. })),
        "a reconfiguration must not open or close the channel: {events:?}"
    );
    let info = pair.a.l2cap_channel(cid_a).expect("channel is visible");
    assert_eq!(info.state, ChannelState::Config);
    assert_eq!(info.remote_mtu, Some(512));

    // The mode did not change: the positive response is queued first, then the
    // reverse Configure Request for this side's direction.
    let response = poll_pdu(&mut pair.a, &pair.ca, pair.now);
    assert_eq!(response[4], 0x05, "expected a Configure Response");
    assert_eq!(response[5], 40);
    assert_eq!(
        u16::from_le_bytes([response[12], response[13]]),
        0,
        "the reconfiguration must be accepted"
    );
    let reverse = poll_pdu(&mut pair.a, &pair.ca, pair.now);
    assert_eq!(
        reverse[4], 0x04,
        "the reverse direction must get its own Configure Request"
    );
    let reverse_id = reverse[5];

    let mut acceptance = Vec::new();
    acceptance.extend_from_slice(&cid_a.raw().to_le_bytes());
    acceptance.extend_from_slice(&0u16.to_le_bytes());
    acceptance.extend_from_slice(&0u16.to_le_bytes());
    inject_signaling(
        &mut pair.a,
        pair.now,
        pair.handle,
        &signal_command(0x05, reverse_id, &acceptance),
    );

    let events = drain(&mut pair.a);
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, TestEvent::Reconfigured { .. }))
            .count(),
        1,
        "expected exactly one reconfiguration completion: {events:?}"
    );
    assert!(
        events
            .iter()
            .all(|event| !matches!(event, TestEvent::Opened { .. })),
        "a reconfiguration must not look like a fresh open: {events:?}"
    );
    let info = pair.a.l2cap_channel(cid_a).expect("channel is visible");
    assert_eq!(info.state, ChannelState::Open);
    assert_eq!(info.remote_mtu, Some(512));
}

/// An unacceptable Configure Request on an OPEN channel is refused with a
/// negative response and leaves the channel open with its previous parameters:
/// no half-applied reconfiguration and no reverse request.
#[test]
fn unacceptable_reconfiguration_request_keeps_the_channel_open() {
    let mut pair = open_pair(1024, true);
    let cid_a = pair.cid_a;

    let mut request = Vec::new();
    request.extend_from_slice(&cid_a.raw().to_le_bytes());
    request.extend_from_slice(&0u16.to_le_bytes());
    // Unknown option type in the mandatory range: answered with "Unknown
    // Options", which is a soft failure.
    request.extend_from_slice(&[0x20, 0x02, 0xaa, 0xbb]);
    inject_signaling(
        &mut pair.a,
        pair.now,
        pair.handle,
        &signal_command(0x04, 41, &request),
    );

    let events = drain(&mut pair.a);
    assert!(
        events.iter().all(|event| !matches!(
            event,
            TestEvent::Reconfiguring { .. }
                | TestEvent::Reconfigured { .. }
                | TestEvent::Opened { .. }
                | TestEvent::Closed { .. }
        )),
        "a refused request must not change the channel state: {events:?}"
    );

    let response = poll_pdu(&mut pair.a, &pair.ca, pair.now);
    assert_eq!(response[4], 0x05);
    assert_eq!(response[5], 41);
    assert_eq!(
        u16::from_le_bytes([response[12], response[13]]),
        0x0003,
        "the unknown option must be reported"
    );

    let info = pair.a.l2cap_channel(cid_a).expect("channel is visible");
    assert_eq!(info.state, ChannelState::Open);
    assert_eq!(
        info.remote_mtu,
        Some(672),
        "the refused request must not change the peer MTU"
    );
}
