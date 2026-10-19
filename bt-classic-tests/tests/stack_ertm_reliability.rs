//! M7.3 ERTM reliability through the public stack API.
//!
//! These tests drive two sans-IO stacks over a simulated ACL link. They cover
//! segmentation across ACL fragments, loss, duplication, reordering, window
//! exhaustion, retransmission and monitor timers, the maximum-transmit limit,
//! controller flush handling, and teardown.

mod support;

use bt_classic_core::{
    BdAddr, ChannelId, ChannelState, ConnHandle, DefaultStack, Duration, ErtmCounters, ErtmParams,
    Event, Instant, L2capChannelParams, L2capMode, PbFlag, PsmPolicy, StackConfig, Status,
    hci::codes::{event_code, op},
};
use support::fake_controller::FakeController;

const PEER_A: BdAddr = BdAddr::new([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
const PEER_B: BdAddr = BdAddr::new([0x66, 0x55, 0x44, 0x33, 0x22, 0x11]);
const PSM: u16 = 0x1001;

#[derive(Debug, PartialEq, Eq)]
enum TestEvent {
    Request {
        cid: ChannelId,
    },
    Opened {
        cid: ChannelId,
    },
    Data {
        cid: ChannelId,
        data: Vec<u8>,
    },
    Closed {
        cid: ChannelId,
        reason: Status,
    },
    Flushed {
        cid: ChannelId,
        first_seq: u8,
        last_seq: u8,
    },
    TxReady {
        cid: ChannelId,
    },
    Other,
}

fn drain(stack: &mut DefaultStack) -> Vec<TestEvent> {
    let mut events = Vec::new();
    while let Some(event) = stack.poll_event() {
        events.push(match event {
            Event::L2capChannelRequest { cid, .. } => TestEvent::Request { cid },
            Event::L2capChannelOpened { cid, .. } => TestEvent::Opened { cid },
            Event::L2capData { cid, data, .. } => TestEvent::Data {
                cid,
                data: data.to_vec(),
            },
            Event::L2capChannelClosed { cid, reason, .. } => TestEvent::Closed { cid, reason },
            Event::L2capFlush {
                cid,
                first_seq,
                last_seq,
                ..
            } => TestEvent::Flushed {
                cid,
                first_seq,
                last_seq,
            },
            Event::L2capTxReady { cid } => TestEvent::TxReady { cid },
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

fn pump(pair: &mut Pair) {
    let mut buffer = [0u8; 1024];

    for _ in 0..4096 {
        let mut progressed = false;

        while let Some(tx) = pair.a.poll_acl(&mut buffer) {
            let handle = tx.handle;
            let pb = tx.pb;
            let data = tx.data.to_vec();
            pair.b.handle_acl_data(pair.now, handle, pb, &data).unwrap();
            pair.ca.completed_packets(&mut pair.a, pair.now, handle, 1);
            progressed = true;
        }

        while let Some(tx) = pair.b.poll_acl(&mut buffer) {
            let handle = tx.handle;
            let pb = tx.pb;
            let data = tx.data.to_vec();
            pair.a.handle_acl_data(pair.now, handle, pb, &data).unwrap();
            pair.cb.completed_packets(&mut pair.b, pair.now, handle, 1);
            progressed = true;
        }

        if !progressed {
            return;
        }
    }

    panic!("simulated link did not settle");
}

fn params(
    tx_window: u8,
    mps: u16,
    max_transmit: u8,
    retransmission_timeout: u16,
    monitor_timeout: u16,
) -> ErtmParams {
    ErtmParams {
        tx_window,
        max_transmit,
        retransmission_timeout,
        monitor_timeout,
        mps,
        fcs: true,
    }
}

struct Pair {
    a: DefaultStack,
    ca: FakeController,
    b: DefaultStack,
    cb: FakeController,
    handle: ConnHandle,
    now: Instant,
}

fn new_pair(acl_mtu: u16) -> Pair {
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
    drain(&mut a);
    drain(&mut b);

    Pair {
        a,
        ca,
        b,
        cb,
        handle,
        now,
    }
}

fn establish_pair(acl_mtu: u16, params: ErtmParams) -> (Pair, ChannelId, ChannelId) {
    let mut pair = new_pair(acl_mtu);
    pair.b
        .register_psm(PSM, PsmPolicy::accepting_ertm(672, params))
        .unwrap();
    let cid_a = pair
        .a
        .l2cap_connect_with_params(
            pair.now,
            pair.handle,
            PSM,
            L2capChannelParams::enhanced_retransmission(672, params),
        )
        .unwrap();
    pump(&mut pair);

    let cid_b = drain(&mut pair.b)
        .into_iter()
        .find_map(|event| match event {
            TestEvent::Opened { cid } => Some(cid),
            _ => None,
        })
        .expect("responder did not open the channel");

    let info = pair.a.l2cap_channel(cid_a).unwrap();
    assert_eq!(info.state, ChannelState::Open);
    assert_eq!(info.mode, L2capMode::EnhancedRetransmission);

    (pair, cid_a, cid_b)
}

/// Polls one complete ACL PDU and releases its controller credit.
fn poll_pdu(pair: &mut Pair, from_a: bool) -> Option<(ConnHandle, PbFlag, Vec<u8>)> {
    let mut buffer = [0u8; 1024];
    if from_a {
        let tx = pair.a.poll_acl(&mut buffer)?;
        let result = (tx.handle, tx.pb, tx.data.to_vec());
        pair.ca
            .completed_packets(&mut pair.a, pair.now, result.0, 1);
        Some(result)
    } else {
        let tx = pair.b.poll_acl(&mut buffer)?;
        let result = (tx.handle, tx.pb, tx.data.to_vec());
        pair.cb
            .completed_packets(&mut pair.b, pair.now, result.0, 1);
        Some(result)
    }
}

#[test]
fn sdu_larger_than_acl_mtu_segments_and_reassembles() {
    let sdu: Vec<u8> = (0..600).map(|value| (value % 251) as u8).collect();
    let (mut pair, cid_a, cid_b) = establish_pair(27, params(8, 64, 3, 200, 12_000));

    pair.a.l2cap_send(cid_a, &sdu).unwrap();
    pump(&mut pair);

    let received = drain(&mut pair.b)
        .into_iter()
        .find_map(|event| match event {
            TestEvent::Data { cid, data } if cid == cid_b => Some(data),
            _ => None,
        })
        .expect("responder did not receive the SDU");
    assert_eq!(received, sdu);

    let events = drain(&mut pair.a);
    assert!(
        events
            .iter()
            .any(|event| matches!(event, TestEvent::TxReady { cid } if *cid == cid_a)),
        "initiator did not report TX readiness: {events:?}"
    );

    let counters = pair.a.l2cap_ertm_counters(cid_a).unwrap();
    assert_eq!(counters.retransmissions, 0);
    assert_eq!(counters.sequence_errors, 0);
    assert_eq!(counters.fcs_errors, 0);
}

#[test]
fn loss_triggers_retransmission_and_recovers() {
    let sdu = [0x5au8; 150];
    let (mut pair, cid_a, cid_b) = establish_pair(1024, params(1, 64, 3, 200, 12_000));
    pair.a.l2cap_send(cid_a, &sdu).unwrap();

    // Relay everything except the first ACL packet from A to B.
    let mut dropped = false;
    for _ in 0..256 {
        let mut progressed = false;
        while let Some((handle, pb, data)) = poll_pdu(&mut pair, true) {
            progressed = true;
            if dropped {
                pair.b.handle_acl_data(pair.now, handle, pb, &data).unwrap();
            } else {
                dropped = true;
            }
        }
        while let Some((handle, pb, data)) = poll_pdu(&mut pair, false) {
            progressed = true;
            pair.a.handle_acl_data(pair.now, handle, pb, &data).unwrap();
        }
        if !progressed {
            break;
        }
    }
    assert!(dropped, "the first frame was not transmitted");

    let counters = pair.a.l2cap_ertm_counters(cid_a).unwrap();
    assert_eq!(counters.retransmissions, 0);

    // The retransmission timer recovers the dropped frame.
    pair.now = pair.now.wrapping_add(Duration::from_millis(250));
    pair.a.handle_timeout(pair.now);
    pair.b.handle_timeout(pair.now);
    pump(&mut pair);

    let received = drain(&mut pair.b)
        .into_iter()
        .find_map(|event| match event {
            TestEvent::Data { cid, data } if cid == cid_b => Some(data),
            _ => None,
        })
        .expect("responder did not recover the SDU");
    assert_eq!(received, sdu);

    let counters = pair.a.l2cap_ertm_counters(cid_a).unwrap();
    assert!(counters.retransmissions > 0, "no retransmission counted");
}

#[test]
fn duplicate_frames_are_discarded_and_acknowledged() {
    let sdu = [0x33u8; 40];
    let (mut pair, cid_a, cid_b) = establish_pair(1024, params(4, 64, 3, 200, 12_000));
    pair.a.l2cap_send(cid_a, &sdu).unwrap();

    let (handle, pb, data) = poll_pdu(&mut pair, true).expect("no frame from A");
    // Deliver the same complete I-frame twice.
    pair.b.handle_acl_data(pair.now, handle, pb, &data).unwrap();
    pair.b.handle_acl_data(pair.now, handle, pb, &data).unwrap();
    pump(&mut pair);

    let received: Vec<_> = drain(&mut pair.b)
        .into_iter()
        .filter_map(|event| match event {
            TestEvent::Data { cid, data } if cid == cid_b => Some(data),
            _ => None,
        })
        .collect();
    assert_eq!(received, vec![sdu.to_vec()], "duplicate SDU delivered");

    let counters = pair.a.l2cap_ertm_counters(cid_a).unwrap();
    assert_eq!(counters.sequence_errors, 0);
}

#[test]
fn reordered_frames_recover_with_selective_reject() {
    let sdu: Vec<u8> = (0..150u8).collect();
    let (mut pair, cid_a, cid_b) = establish_pair(1024, params(4, 64, 3, 200, 12_000));
    pair.a.l2cap_send(cid_a, &sdu).unwrap();

    let first = poll_pdu(&mut pair, true).expect("no first frame");
    let second = poll_pdu(&mut pair, true).expect("no second frame");

    // Deliver the second I-frame before the first.
    pair.b
        .handle_acl_data(pair.now, second.0, second.1, &second.2)
        .unwrap();
    pair.b
        .handle_acl_data(pair.now, first.0, first.1, &first.2)
        .unwrap();
    pump(&mut pair);

    let received = drain(&mut pair.b)
        .into_iter()
        .find_map(|event| match event {
            TestEvent::Data { cid, data } if cid == cid_b => Some(data),
            _ => None,
        })
        .expect("responder did not recover reordered frames");
    assert_eq!(received, sdu);
}

#[test]
fn full_window_stalls_tx_and_is_observable() {
    let sdu = [0x77u8; 200];
    let (mut pair, cid_a, _) = establish_pair(1024, params(2, 32, 3, 200, 12_000));
    pair.a.l2cap_send(cid_a, &sdu).unwrap();

    // Poll without delivering: only the negotiated window may be outstanding.
    let mut frames = Vec::new();
    while let Some((handle, pb, data)) = poll_pdu(&mut pair, true) {
        frames.push((handle, pb, data));
    }
    assert_eq!(frames.len(), 2, "TX window was not enforced");

    let info = pair.a.l2cap_channel(cid_a).unwrap();
    assert!(info.ertm_stalled, "stall was not observable");
    let counters = info.ertm_counters.unwrap();
    assert!(counters.window_stalls > 0, "window stall not counted");

    // Delivering the frames reopens the window and completes the SDU.
    for (handle, pb, data) in frames {
        pair.b.handle_acl_data(pair.now, handle, pb, &data).unwrap();
    }
    pump(&mut pair);

    let events = drain(&mut pair.b);
    assert!(
        events
            .iter()
            .any(|event| matches!(event, TestEvent::Data { .. })),
        "SDU was not reassembled after the stall"
    );
}

#[test]
fn monitor_timeout_closes_the_channel_and_keeps_counters() {
    let sdu = [0x44u8; 150];
    let (mut pair, cid_a, _) = establish_pair(1024, params(2, 64, 255, 200, 1_000));
    pair.a.l2cap_send(cid_a, &sdu).unwrap();

    // Transmit but never deliver the frames.
    while poll_pdu(&mut pair, true).is_some() {}

    // Step through two retransmissions, then reach the monitor deadline.
    for _ in 0..2 {
        pair.now = pair.now.wrapping_add(Duration::from_millis(250));
        pair.a.handle_timeout(pair.now);
        while poll_pdu(&mut pair, true).is_some() {}
    }
    pair.now = pair.now.wrapping_add(Duration::from_millis(600));
    pair.a.handle_timeout(pair.now);

    assert!(
        pair.a.l2cap_channel(cid_a).is_none(),
        "channel survived the monitor timeout"
    );
    let events = drain(&mut pair.a);
    assert!(
        events.iter().any(|event| matches!(
            event,
            TestEvent::Closed {
                cid,
                reason: Status::CONNECTION_TIMEOUT,
            } if *cid == cid_a
        )),
        "no connection-timeout close event: {events:?}"
    );

    let totals = pair.a.l2cap_ertm_totals();
    assert_eq!(totals.monitor_timeouts, 1);
    assert!(totals.retransmissions > 0);
}

#[test]
fn maximum_transmit_limit_closes_the_channel() {
    let sdu = [0x55u8; 150];
    let (mut pair, cid_a, _) = establish_pair(1024, params(1, 64, 2, 200, 12_000));
    pair.a.l2cap_send(cid_a, &sdu).unwrap();
    while poll_pdu(&mut pair, true).is_some() {}

    for _ in 0..3 {
        pair.now = pair.now.wrapping_add(Duration::from_millis(250));
        pair.a.handle_timeout(pair.now);
        while poll_pdu(&mut pair, true).is_some() {}
    }

    assert!(
        pair.a.l2cap_channel(cid_a).is_none(),
        "channel survived the maximum-transmit limit"
    );
    let totals = pair.a.l2cap_ertm_totals();
    assert_eq!(totals.max_transmit_exceeded, 1);
    assert_eq!(totals.monitor_timeouts, 0);
}

#[test]
fn flush_aborts_the_sdu_and_reports_the_lost_range() {
    let sdu = [0x66u8; 150];
    let (mut pair, cid_a, cid_b) = establish_pair(1024, params(4, 64, 3, 200, 12_000));
    pair.a.l2cap_send(cid_a, &sdu).unwrap();
    let _ = poll_pdu(&mut pair, true).expect("no frame from A");

    pair.ca.event(
        &mut pair.a,
        pair.now,
        event_code::FLUSH_OCCURRED,
        &pair.handle.raw().to_le_bytes(),
    );

    let events = drain(&mut pair.a);
    assert!(
        events.iter().any(|event| matches!(
            event,
            TestEvent::Flushed {
                cid,
                first_seq: 0,
                last_seq: 0,
            } if *cid == cid_a
        )),
        "lost range was not reported: {events:?}"
    );
    assert!(
        events
            .iter()
            .any(|event| matches!(event, TestEvent::TxReady { cid } if *cid == cid_a)),
        "TX buffer was not released: {events:?}"
    );

    // The channel remains open and skips the lost sequence numbers when the
    // application queues another SDU.
    pair.a.l2cap_send(cid_a, &sdu).unwrap();
    let (_, _, next) = poll_pdu(&mut pair, true).expect("no frame after the flush");
    let control = u16::from_le_bytes([next[4], next[5]]);
    assert_eq!(control & 0x0001, 0, "expected an I-frame");
    let seq = ((control >> 1) & 0x3f) as u8;
    assert_ne!(seq, 0, "a flushed sequence number was reused");
    assert!(pair.a.l2cap_channel(cid_a).is_some());
    assert!(pair.b.l2cap_channel(cid_b).is_some());
}

#[test]
fn teardown_releases_ertm_state() {
    let sdu = [0x22u8; 150];
    let (mut pair, cid_a, cid_b) = establish_pair(1024, params(2, 64, 3, 200, 12_000));
    pair.a.l2cap_send(cid_a, &sdu).unwrap();
    let _ = poll_pdu(&mut pair, true).expect("no frame from A");

    let before = pair.a.l2cap_ertm_totals();
    pair.a.l2cap_disconnect(cid_a).unwrap();
    pump(&mut pair);

    assert!(pair.a.l2cap_channel(cid_a).is_none());
    assert!(pair.b.l2cap_channel(cid_b).is_none());
    drain(&mut pair.a);
    drain(&mut pair.b);

    // The timers belonging to the removed channel are no longer deadlines.
    assert!(pair.a.next_deadline().is_none());
    pair.a
        .handle_timeout(pair.now.wrapping_add(Duration::from_secs(60)));

    let after = pair.a.l2cap_ertm_totals();
    assert!(after.retransmissions >= before.retransmissions);
    assert_eq!(after.monitor_timeouts, 0);
}

#[test]
fn remote_busy_is_honored_until_the_receiver_consumes() {
    let first = [0x10u8; 40];
    let second = [0x20u8; 40];
    let (mut pair, cid_a, cid_b) = establish_pair(1024, params(4, 64, 3, 200, 12_000));

    pair.a.l2cap_send(cid_a, &first).unwrap();
    pump(&mut pair);
    // Do not drain B: the first SDU is still pending in the application buffer.
    pair.a.l2cap_send(cid_a, &second).unwrap();
    pump(&mut pair);

    let info = pair.a.l2cap_channel(cid_a).unwrap();
    assert!(info.ertm_stalled, "remote-busy was not observable");

    // Consuming the first SDU frees the receiver and sends an RR, which
    // resumes the stalled transmitter.
    let events = drain(&mut pair.b);
    assert!(
        events
            .iter()
            .any(|event| matches!(event, TestEvent::Data { cid, data } if *cid == cid_b && data.as_slice() == first)),
        "the first SDU was not delivered"
    );
    pump(&mut pair);

    let received = drain(&mut pair.b)
        .into_iter()
        .find_map(|event| match event {
            TestEvent::Data { cid, data } if cid == cid_b => Some(data),
            _ => None,
        })
        .expect("the second SDU did not resume after the RR");
    assert_eq!(received, second);
}

#[test]
fn connection_loss_releases_ertm_state() {
    let sdu = [0x11u8; 150];
    let (mut pair, cid_a, _) = establish_pair(1024, params(2, 64, 3, 200, 12_000));
    pair.a.l2cap_send(cid_a, &sdu).unwrap();
    let _ = poll_pdu(&mut pair, true).expect("no frame from A");

    pair.ca.disconnection_complete(
        &mut pair.a,
        pair.now,
        Status::SUCCESS,
        pair.handle,
        Status::REMOTE_USER_TERMINATED_CONNECTION,
    );

    assert!(pair.a.l2cap_channel(cid_a).is_none());
    assert!(pair.a.next_deadline().is_none());
    drain(&mut pair.a);
}

#[test]
fn truncated_pdu_rolls_back_reassembly() {
    let sdu: Vec<u8> = (0..150u8).collect();
    let (mut pair, cid_a, cid_b) = establish_pair(1024, params(4, 64, 3, 200, 12_000));
    pair.a.l2cap_send(cid_a, &sdu).unwrap();

    let start = poll_pdu(&mut pair, true).expect("no Start frame");
    let cont = poll_pdu(&mut pair, true).expect("no Continue frame");
    let end = poll_pdu(&mut pair, true).expect("no End frame");

    pair.b
        .handle_acl_data(pair.now, start.0, start.1, &start.2)
        .unwrap();

    // A complete ACL packet whose payload is shorter than its L2CAP length.
    let truncated = &cont.2[..cont.2.len() - 10];
    assert_eq!(
        pair.b.handle_acl_data(pair.now, cont.0, cont.1, truncated),
        Err(bt_classic_core::Error::Malformed)
    );

    // The retransmitted Continue must start from the state after Start, not
    // from the partially appended truncated payload.
    pair.b
        .handle_acl_data(pair.now, cont.0, cont.1, &cont.2)
        .unwrap();
    pair.b
        .handle_acl_data(pair.now, end.0, end.1, &end.2)
        .unwrap();
    pump(&mut pair);

    let received = drain(&mut pair.b)
        .into_iter()
        .find_map(|event| match event {
            TestEvent::Data { cid, data } if cid == cid_b => Some(data),
            _ => None,
        })
        .expect("responder did not recover from the truncated PDU");
    assert_eq!(received, sdu);
}

#[test]
fn basic_mode_counters_are_absent() {
    let mut pair = new_pair(1024);
    pair.b.register_psm(PSM, PsmPolicy::accepting(672)).unwrap();
    let cid_a = pair.a.l2cap_connect(pair.now, pair.handle, PSM).unwrap();
    pump(&mut pair);
    let cid_b = drain(&mut pair.b)
        .into_iter()
        .find_map(|event| match event {
            TestEvent::Opened { cid } => Some(cid),
            _ => None,
        })
        .expect("responder did not open the channel");

    pair.a.l2cap_send(cid_a, &[1, 2, 3]).unwrap();
    pump(&mut pair);
    assert!(
        drain(&mut pair.b)
            .iter()
            .any(|event| matches!(event, TestEvent::Data { cid, .. } if *cid == cid_b))
    );

    let info = pair.a.l2cap_channel(cid_a).unwrap();
    assert!(!info.ertm_stalled);
    assert_eq!(info.ertm_counters, None);
    assert_eq!(pair.a.l2cap_ertm_counters(cid_a), None);
    assert_eq!(pair.a.l2cap_ertm_totals(), ErtmCounters::default());
}
