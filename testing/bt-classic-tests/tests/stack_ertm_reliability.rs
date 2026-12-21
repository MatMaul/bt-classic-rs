//! ERTM reliability through the public stack API.
//!
//! These tests drive two sans-IO stacks over a simulated ACL link. They cover
//! segmentation across ACL fragments, loss, duplication, reordering, FCS
//! corruption, SREJ/REJ recovery, window exhaustion, retransmission and monitor
//! timers, the maximum-transmit limit, sequence-number wrap, asymmetric
//! negotiated parameters, SDU size boundaries, controller flush handling, and
//! teardown.

mod support;

use bt_classic_core::{
    ChannelId, ChannelState, DefaultHost, ErtmParams, Event, L2capChannelParams, L2capMode,
    PsmPolicy, ReliabilityCounters, SIGNALING_CID, SegmentedParams,
};
use bt_core::{Duration, PbFlag, Status, hci::codes::event_code};
use support::{
    ertm,
    stack::{Pair, l2cap_pdu, signal_command},
};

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

fn drain(stack: &mut DefaultHost) -> Vec<TestEvent> {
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

#[derive(Clone, Copy)]
struct Params {
    segmented: SegmentedParams,
    ertm: ErtmParams,
}

fn params(
    tx_window: u8,
    mps: u16,
    max_transmit: u8,
    retransmission_timeout: u16,
    monitor_timeout: u16,
) -> Params {
    Params {
        segmented: SegmentedParams { mps, fcs: true },
        ertm: ErtmParams {
            tx_window,
            max_transmit,
            retransmission_timeout,
            monitor_timeout,
        },
    }
}

fn establish_pair(acl_mtu: u16, params: Params) -> (Pair, ChannelId, ChannelId) {
    establish_pair_with(acl_mtu, params, params)
}

/// Establishes an ERTM pair with independent parameter sets on each side.
fn establish_pair_with(
    acl_mtu: u16,
    a_params: Params,
    b_params: Params,
) -> (Pair, ChannelId, ChannelId) {
    establish_pair_with_mtu(acl_mtu, 672, a_params, 672, b_params)
}

/// Establishes an ERTM pair with independent parameter sets and receive MTUs.
fn establish_pair_with_mtu(
    acl_mtu: u16,
    a_mtu_b: u16,
    a_params: Params,
    b_mtu: u16,
    b_params: Params,
) -> (Pair, ChannelId, ChannelId) {
    let mut pair = Pair::new(acl_mtu);
    pair.b
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::accepting_ertm(b_mtu, b_params.segmented, b_params.ertm),
        )
        .unwrap();
    let cid_a = pair
        .a
        .l2cap_connect_with_params(
            pair.now,
            pair.handle,
            bt_classic_core::Psm::new(PSM).unwrap(),
            L2capChannelParams::enhanced_retransmission(a_mtu_b, a_params.segmented, a_params.ertm),
        )
        .unwrap();
    pair.pump();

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
    assert_eq!(info.segmented, Some(a_params.segmented));
    assert_eq!(info.ertm, Some(a_params.ertm));
    // The peer's Configure Request carries zero timeouts by specification
    // (§8.6.2.1), so the stored remote parameters keep those wire values.
    assert_eq!(info.remote_ertm, Some(b_params.ertm.request_timeouts()));

    (pair, cid_a, cid_b)
}

type Packet = (bt_core::ConnHandle, PbFlag, Vec<u8>);

/// Polls every PDU the stack currently wants to send.
fn poll_all(pair: &mut Pair, from_a: bool) -> Vec<Packet> {
    let mut packets = Vec::new();
    while let Some(packet) = pair.poll_pdu(from_a) {
        packets.push(packet);
    }
    packets
}

/// Injects a complete L2CAP PDU as if it came from the peer.
fn inject(pair: &mut Pair, from_a: bool, pdu: &[u8]) {
    let now = pair.now;
    let handle = pair.handle;
    let stack = if from_a { &mut pair.b } else { &mut pair.a };
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, pdu)
        .unwrap();
}

/// Drains an SDU delivered on `cid` to the responder.
fn received_on_b(pair: &mut Pair, cid: ChannelId) -> Option<Vec<u8>> {
    drain(&mut pair.b)
        .into_iter()
        .find_map(|event| match event {
            TestEvent::Data {
                cid: event_cid,
                data,
            } if event_cid == cid => Some(data),
            _ => None,
        })
}

/// Asserts that a fatal ERTM close queued a Disconnection Request, completes
/// the disconnection against the peer, and returns the reason reported to the
/// local application (exactly once).
fn complete_fatal_disconnection(pair: &mut Pair, from_a: bool, cid: ChannelId) -> Status {
    let info = if from_a {
        pair.a.l2cap_channel(cid)
    } else {
        pair.b.l2cap_channel(cid)
    }
    .expect("the channel closed before the peer answered");
    assert_eq!(info.state, ChannelState::WaitDisconnect);
    let remote_cid = info.remote_cid.expect("channel has no remote CID");

    let request = poll_all(pair, from_a);
    assert_eq!(
        request.len(),
        1,
        "expected a single Disconnection Request, got {request:?}"
    );
    assert_eq!(request[0].2[4], 0x06, "not a Disconnection Request");
    assert_eq!(
        u16::from_le_bytes([request[0].2[8], request[0].2[9]]),
        remote_cid,
        "the request must name the peer's channel"
    );
    assert_eq!(
        u16::from_le_bytes([request[0].2[10], request[0].2[11]]),
        cid.raw(),
        "the request must name our channel"
    );

    pair.deliver(from_a, request[0].clone());
    let response = poll_all(pair, !from_a);
    assert_eq!(
        response.len(),
        1,
        "expected a single Disconnection Response, got {response:?}"
    );
    assert_eq!(response[0].2[4], 0x07, "not a Disconnection Response");
    pair.deliver(!from_a, response[0].clone());

    let stack = if from_a { &mut pair.a } else { &mut pair.b };
    assert!(
        stack.l2cap_channel(cid).is_none(),
        "channel survived the disconnection procedure"
    );
    let closed: Vec<_> = drain(stack)
        .into_iter()
        .filter_map(|event| match event {
            TestEvent::Closed {
                cid: event_cid,
                reason,
            } if event_cid == cid => Some(reason),
            _ => None,
        })
        .collect();
    assert_eq!(closed.len(), 1, "expected exactly one ChannelClosed");
    closed[0]
}

/// Drains an SDU delivered on `cid` to the initiator.
fn received_on_a(pair: &mut Pair, cid: ChannelId) -> Option<Vec<u8>> {
    drain(&mut pair.a)
        .into_iter()
        .find_map(|event| match event {
            TestEvent::Data {
                cid: event_cid,
                data,
            } if event_cid == cid => Some(data),
            _ => None,
        })
}

#[test]
fn sdu_larger_than_acl_mtu_segments_and_reassembles() {
    let sdu: Vec<u8> = (0..600).map(|value| (value % 251) as u8).collect();
    let (mut pair, cid_a, cid_b) = establish_pair(27, params(8, 64, 3, 200, 12_000));

    pair.a.l2cap_send(cid_a, &sdu).unwrap();
    pair.pump();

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

    let counters = pair.a.l2cap_reliability_counters(cid_a).unwrap();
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
        while let Some((handle, pb, data)) = pair.poll_pdu(true) {
            progressed = true;
            if dropped {
                pair.b.handle_acl_data(pair.now, handle, pb, &data).unwrap();
            } else {
                dropped = true;
            }
        }
        while let Some((handle, pb, data)) = pair.poll_pdu(false) {
            progressed = true;
            pair.a.handle_acl_data(pair.now, handle, pb, &data).unwrap();
        }
        if !progressed {
            break;
        }
    }
    assert!(dropped, "the first frame was not transmitted");

    let counters = pair.a.l2cap_reliability_counters(cid_a).unwrap();
    assert_eq!(counters.retransmissions, 0);

    // The retransmission timer recovers the dropped frame.
    pair.now = pair.now.wrapping_add(Duration::from_millis(2_500));
    pair.a.handle_timeout(pair.now);
    pair.b.handle_timeout(pair.now);
    pair.pump();

    let received = drain(&mut pair.b)
        .into_iter()
        .find_map(|event| match event {
            TestEvent::Data { cid, data } if cid == cid_b => Some(data),
            _ => None,
        })
        .expect("responder did not recover the SDU");
    assert_eq!(received, sdu);

    let counters = pair.a.l2cap_reliability_counters(cid_a).unwrap();
    assert!(counters.retransmissions > 0, "no retransmission counted");
}

#[test]
fn retransmission_timer_uses_the_two_second_acl_u_floor() {
    let sdu = [0x66u8; 40];
    // Zero is the required Configure Request wire value on ACL-U; the runtime
    // timer is derived locally with the §8.6.2.1 no-flush floor.
    let (mut pair, cid_a, _) = establish_pair(1024, params(1, 64, 3, 0, 0));
    pair.a.l2cap_send(cid_a, &sdu).unwrap();
    let _ = pair.poll_pdu(true).expect("no I-frame");

    // One second is below the 2 s floor: no poll and no retransmission.
    pair.now = pair.now.wrapping_add(Duration::from_millis(1_000));
    pair.a.handle_timeout(pair.now);
    assert!(
        poll_all(&mut pair, true).is_empty(),
        "the retransmission timer fired below the 2 s ACL-U floor"
    );
    assert_eq!(
        pair.a
            .l2cap_reliability_counters(cid_a)
            .unwrap()
            .retransmissions,
        0
    );

    // Crossing the floor starts the poll handshake.
    pair.now = pair.now.wrapping_add(Duration::from_millis(1_100));
    pair.a.handle_timeout(pair.now);
    let frames = poll_all(&mut pair, true);
    assert_eq!(
        frames.len(),
        1,
        "expected one poll once the 2 s floor elapsed: {frames:?}"
    );
    assert!(ertm::is_supervisory(&frames[0].2));
    assert!(ertm::poll(&frames[0].2), "the retry was not a poll");
}

#[test]
fn duplicate_frames_are_discarded_and_acknowledged() {
    let sdu = [0x33u8; 40];
    let (mut pair, cid_a, cid_b) = establish_pair(1024, params(4, 64, 3, 200, 12_000));
    pair.a.l2cap_send(cid_a, &sdu).unwrap();

    let (handle, pb, data) = pair.poll_pdu(true).expect("no frame from A");
    // Deliver the same complete I-frame twice.
    pair.b.handle_acl_data(pair.now, handle, pb, &data).unwrap();
    pair.b.handle_acl_data(pair.now, handle, pb, &data).unwrap();
    pair.pump();

    let received: Vec<_> = drain(&mut pair.b)
        .into_iter()
        .filter_map(|event| match event {
            TestEvent::Data { cid, data } if cid == cid_b => Some(data),
            _ => None,
        })
        .collect();
    assert_eq!(received, vec![sdu.to_vec()], "duplicate SDU delivered");

    let counters = pair.a.l2cap_reliability_counters(cid_a).unwrap();
    assert_eq!(counters.sequence_errors, 0);
}

#[test]
fn reordered_frames_recover_with_selective_reject() {
    let sdu: Vec<u8> = (0..150u8).collect();
    let (mut pair, cid_a, cid_b) = establish_pair(1024, params(4, 64, 3, 200, 12_000));
    pair.a.l2cap_send(cid_a, &sdu).unwrap();

    let first = pair.poll_pdu(true).expect("no first frame");
    let second = pair.poll_pdu(true).expect("no second frame");

    // Deliver the second I-frame before the first.
    pair.b
        .handle_acl_data(pair.now, second.0, second.1, &second.2)
        .unwrap();
    pair.b
        .handle_acl_data(pair.now, first.0, first.1, &first.2)
        .unwrap();
    pair.pump();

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
    while let Some((handle, pb, data)) = pair.poll_pdu(true) {
        frames.push((handle, pb, data));
    }
    assert_eq!(frames.len(), 2, "TX window was not enforced");

    let info = pair.a.l2cap_channel(cid_a).unwrap();
    assert!(info.stalled, "stall was not observable");
    let counters = info.reliability_counters.unwrap();
    assert!(counters.window_stalls > 0, "window stall not counted");

    // Delivering the frames reopens the window and completes the SDU.
    for (handle, pb, data) in frames {
        pair.b.handle_acl_data(pair.now, handle, pb, &data).unwrap();
    }
    pair.pump();

    let events = drain(&mut pair.b);
    assert!(
        events
            .iter()
            .any(|event| matches!(event, TestEvent::Data { .. })),
        "SDU was not reassembled after the stall"
    );
}

#[test]
fn idle_channel_survives_past_the_monitor_timeout() {
    let sdu = [0x44u8; 150];
    let (mut pair, cid_a, _) = establish_pair(1024, params(2, 64, 255, 200, 1_000));
    pair.a.l2cap_send(cid_a, &sdu).unwrap();

    // Transmit but never deliver the frames, leaving data unacknowledged.
    while pair.poll_pdu(true).is_some() {}

    // The Monitor Timer only detects a lost S-frame with P=1, so before a poll
    // is outstanding no amount of idling may close the channel. The
    // Retransmission Timer expiring after the jump starts the poll handshake
    // instead of retransmitting I-frames.
    pair.now = pair.now.wrapping_add(Duration::from_millis(13_000));
    pair.a.handle_timeout(pair.now);
    let frames = poll_all(&mut pair, true);

    assert!(
        pair.a.l2cap_channel(cid_a).is_some(),
        "an idle channel with unacknowledged data was closed"
    );
    let events = drain(&mut pair.a);
    assert!(
        !events.iter().any(|event| matches!(
            event,
            TestEvent::Closed {
                cid,
                reason: Status::CONNECTION_TIMEOUT,
            } if *cid == cid_a
        )),
        "unexpected connection-timeout close: {events:?}"
    );

    let totals = pair.a.l2cap_reliability_totals();
    assert_eq!(totals.monitor_timeouts, 0);
    assert_eq!(totals.max_transmit_exceeded, 0);
    assert_eq!(
        totals.retransmissions, 0,
        "I-frames were retransmitted without an F=1 response"
    );
    assert_eq!(frames.len(), 1, "expected only the poll, got {frames:?}");
    assert!(ertm::is_supervisory(&frames[0].2));
    assert!(ertm::poll(&frames[0].2), "the retry was not a poll");
    assert!(!ertm::final_bit(&frames[0].2));
}

#[test]
fn remote_busy_channel_survives_past_the_monitor_timeout() {
    let first = [0x10u8; 40];
    let second = [0x20u8; 40];
    let (mut pair, cid_a, _) = establish_pair(1024, params(4, 64, 255, 200, 1_000));

    pair.a.l2cap_send(cid_a, &first).unwrap();
    pair.pump();
    // Leaving the first SDU undrained keeps B busy and makes it answer with RNR.
    pair.a.l2cap_send(cid_a, &second).unwrap();
    pair.pump();

    let info = pair.a.l2cap_channel(cid_a).unwrap();
    assert!(info.stalled, "remote-busy was not observable");

    // Remote-busy does not suppress the retransmission timeout: the pending
    // data triggers a poll, and the poll's Monitor Timer waits for the F=1
    // response. A single expiry must not close a busy-but-alive channel.
    pair.now = pair.now.wrapping_add(Duration::from_millis(13_000));
    pair.a.handle_timeout(pair.now);

    assert!(
        pair.a.l2cap_channel(cid_a).is_some(),
        "a remote-busy channel was closed"
    );
    let events = drain(&mut pair.a);
    assert!(
        !events.iter().any(|event| matches!(
            event,
            TestEvent::Closed {
                cid,
                reason: Status::CONNECTION_TIMEOUT,
            } if *cid == cid_a
        )),
        "unexpected connection-timeout close: {events:?}"
    );
    assert_eq!(pair.a.l2cap_reliability_totals().monitor_timeouts, 0);
}

#[test]
fn retransmission_timeout_sends_a_poll_and_defers_i_frames_until_final() {
    let sdu: Vec<u8> = (0..150u8).collect();
    let (mut pair, cid_a, cid_b) = establish_pair(1024, params(4, 64, 3, 200, 12_000));
    pair.a.l2cap_send(cid_a, &sdu).unwrap();

    let frames = poll_all(&mut pair, true);
    assert_eq!(frames.len(), 3, "expected three I-frames");
    for frame in &frames {
        assert!(!ertm::is_supervisory(&frame.2));
        assert!(!ertm::poll(&frame.2));
        assert!(!ertm::final_bit(&frame.2));
    }

    // None of the frames reached the peer, so the Retransmission Timer expires.
    pair.now = pair.now.wrapping_add(Duration::from_millis(2_500));
    pair.a.handle_timeout(pair.now);

    // §8.6.5.7: the expiry sends RR(P=1) and enters WAIT_F. No I-frame may be
    // retransmitted until the F=1 response arrives.
    let poll = poll_all(&mut pair, true);
    assert_eq!(poll.len(), 1, "expected only the poll, got {poll:?}");
    assert!(ertm::is_supervisory(&poll[0].2));
    assert_eq!(
        ertm::supervisory_function(&poll[0].2),
        Some(ertm::Supervisory::Rr)
    );
    assert!(ertm::poll(&poll[0].2), "the S-frame did not carry P=1");
    assert!(!ertm::final_bit(&poll[0].2));
    assert_eq!(
        pair.a
            .l2cap_reliability_counters(cid_a)
            .unwrap()
            .retransmissions,
        0,
        "I-frames were retransmitted before the F=1 response"
    );

    // The receiver answers a poll with F=1 and P=0 (§8.6.1.5).
    pair.deliver(true, poll[0].clone());
    let answer = poll_all(&mut pair, false);
    assert_eq!(answer.len(), 1, "expected one poll answer, got {answer:?}");
    assert!(ertm::is_supervisory(&answer[0].2));
    assert_eq!(
        ertm::supervisory_function(&answer[0].2),
        Some(ertm::Supervisory::Rr)
    );
    assert!(
        ertm::final_bit(&answer[0].2),
        "the answer did not carry F=1"
    );
    assert!(!ertm::poll(&answer[0].2));

    // §8.6.5.8: the F=1 response releases the retransmission of every
    // unacknowledged I-frame starting at ReqSeq.
    pair.deliver(false, answer[0].clone());
    let retransmitted = poll_all(&mut pair, true);
    assert_eq!(retransmitted.len(), 3, "unacked I-frames were not resent");
    for (index, frame) in retransmitted.iter().enumerate() {
        assert!(!ertm::is_supervisory(&frame.2));
        assert_eq!(ertm::tx_seq(&frame.2), index as u8);
        assert!(!ertm::final_bit(&frame.2));
    }
    assert_eq!(
        pair.a
            .l2cap_reliability_counters(cid_a)
            .unwrap()
            .retransmissions,
        3,
        "each unacknowledged frame should be retransmitted once"
    );

    for frame in &retransmitted {
        pair.deliver(true, frame.clone());
    }
    pair.pump();
    assert_eq!(
        received_on_b(&mut pair, cid_b).as_deref(),
        Some(sdu.as_slice()),
        "the poll-driven retransmission did not reassemble the SDU"
    );
}

#[test]
fn peer_polls_are_answered_with_the_final_bit() {
    let (mut pair, cid_a, _) = establish_pair(1024, params(4, 64, 3, 200, 12_000));

    let poll = ertm::s_frame(cid_a.raw(), ertm::Supervisory::Rr, 0, true, false, true);
    inject(&mut pair, false, &poll);

    let answer = poll_all(&mut pair, true);
    assert_eq!(answer.len(), 1, "expected one poll answer, got {answer:?}");
    assert!(ertm::is_supervisory(&answer[0].2));
    assert!(
        ertm::final_bit(&answer[0].2),
        "the poll was not answered with F=1"
    );
    assert!(!ertm::poll(&answer[0].2));
}

#[test]
fn maximum_transmit_limit_closes_the_channel() {
    let sdu = [0x55u8; 150];
    let (mut pair, cid_a, _) = establish_pair(1024, params(4, 64, 3, 200, 1_000));
    pair.a.l2cap_send(cid_a, &sdu).unwrap();
    while pair.poll_pdu(true).is_some() {}

    // The Retransmission Timer expiry sends the first poll (RetryCount := 1).
    pair.now = pair.now.wrapping_add(Duration::from_millis(2_500));
    pair.a.handle_timeout(pair.now);
    let polls = poll_all(&mut pair, true);
    assert_eq!(polls.len(), 1);
    assert!(ertm::poll(&polls[0].2));
    assert_eq!(pair.a.l2cap_reliability_totals().monitor_timeouts, 0);

    // §8.6.5.8: every Monitor expiry resends the poll until RetryCount reaches
    // MaxTransmit (3).
    for expected in 1..3 {
        pair.now = pair.now.wrapping_add(Duration::from_millis(12_100));
        pair.a.handle_timeout(pair.now);
        let polls = poll_all(&mut pair, true);
        assert_eq!(polls.len(), 1, "the poll was not resent");
        assert!(ertm::poll(&polls[0].2));
        assert_eq!(pair.a.l2cap_reliability_totals().monitor_timeouts, expected);
        assert!(
            pair.a.l2cap_channel(cid_a).is_some(),
            "the channel closed before MaxTransmit was reached"
        );
    }

    // RetryCount reached MaxTransmit: the next expiry starts the normal
    // disconnection procedure (§8.6.5.6 "Close Channel", §5.4 MaxTransmit)
    // instead of dropping the channel locally.
    pair.now = pair.now.wrapping_add(Duration::from_millis(12_100));
    pair.a.handle_timeout(pair.now);

    let reason = complete_fatal_disconnection(&mut pair, true, cid_a);
    assert_eq!(
        reason,
        Status::CONNECTION_TIMEOUT,
        "the application must learn why the channel closed"
    );
    let totals = pair.a.l2cap_reliability_totals();
    assert_eq!(totals.max_transmit_exceeded, 1);
    assert_eq!(totals.monitor_timeouts, 3);
}

#[test]
fn corrupt_req_seq_closes_with_a_disconnection_request() {
    let (mut pair, cid_a, _) = establish_pair(1024, params(4, 64, 3, 200, 12_000));

    // A frame whose ReqSeq acknowledges frames A never sent is a §8.6.5.5
    // `With-Invalid-ReqSeq` protocol error. The payload must not be delivered
    // and the channel must be closed through the normal disconnection procedure.
    let invalid = ertm::i_frame(cid_a.raw(), 0, 5, 0, false, &[0x99], true);
    inject(&mut pair, false, &invalid);

    let events = drain(&mut pair.a);
    assert!(
        !events.iter().any(|event| matches!(
            event,
            TestEvent::Data { cid, .. } if *cid == cid_a
        )),
        "payload from an invalid-ReqSeq frame was delivered"
    );

    let reason = complete_fatal_disconnection(&mut pair, true, cid_a);
    assert_eq!(reason, Status::CONNECTION_TERMINATED_BY_LOCAL_HOST);

    let totals = pair.a.l2cap_reliability_totals();
    assert_eq!(totals.invalid_req_seq, 1);
    assert_eq!(totals.sequence_errors, 0);
}

#[test]
fn malformed_i_frame_closes_with_a_disconnection_request() {
    let (mut pair, cid_a, _) = establish_pair(1024, params(4, 64, 3, 200, 12_000));

    // A Start I-frame without the two-octet L2CAP SDU Length field is a
    // §3.3.7 step 4a invalid-frame condition: the channel must be closed, not
    // merely dropped. The payload must not reach the application.
    let malformed = ertm::i_frame(cid_a.raw(), 0b01, 0, 0, false, &[0x99], true);
    inject(&mut pair, false, &malformed);

    let events = drain(&mut pair.a);
    assert!(
        !events.iter().any(|event| matches!(
            event,
            TestEvent::Data { cid, .. } if *cid == cid_a
        )),
        "a malformed I-frame delivered data"
    );

    let reason = complete_fatal_disconnection(&mut pair, true, cid_a);
    assert_eq!(reason, Status::CONNECTION_TERMINATED_BY_LOCAL_HOST);

    let totals = pair.a.l2cap_reliability_totals();
    assert_eq!(totals.framing_errors, 1);
    assert_eq!(totals.sequence_errors, 0);
    assert_eq!(totals.fcs_errors, 0);
}

#[test]
fn start_sdu_length_above_negotiated_mtu_closes_with_a_disconnection_request() {
    // B advertises a 48-octet receive MTU but its shared buffer holds 672
    // octets, so a Start frame declaring a 100-octet SDU passes the buffer
    // check. §3.3.7 step 4c still requires the channel to be closed because the
    // SDU Length exceeds the MTU B negotiated for the channel.
    let (mut pair, _, cid_b) = establish_pair_with_mtu(
        1024,
        672,
        params(4, 64, 3, 200, 12_000),
        48,
        params(4, 48, 3, 200, 12_000),
    );

    let mut info = Vec::new();
    info.extend_from_slice(&100u16.to_le_bytes());
    info.extend_from_slice(&[0xaa; 4]);
    let start = ertm::i_frame(cid_b.raw(), 0b01, 0, 0, false, &info, true);
    inject(&mut pair, true, &start);

    let events = drain(&mut pair.b);
    assert!(
        !events.iter().any(|event| matches!(
            event,
            TestEvent::Data { cid, .. } if *cid == cid_b
        )),
        "an SDU above the negotiated MTU was delivered"
    );

    let reason = complete_fatal_disconnection(&mut pair, false, cid_b);
    assert_eq!(reason, Status::CONNECTION_TERMINATED_BY_LOCAL_HOST);

    let totals = pair.b.l2cap_reliability_totals();
    assert_eq!(totals.framing_errors, 1);
    assert_eq!(totals.sequence_errors, 0);
}

#[test]
fn zero_max_transmit_never_closes_the_channel() {
    let sdu = [0x77u8; 150];
    // MaxTransmit 0 means infinite retransmissions in ERTM (§5.4).
    let (mut pair, cid_a, _) = establish_pair(1024, params(4, 64, 0, 200, 1_000));
    pair.a.l2cap_send(cid_a, &sdu).unwrap();
    while pair.poll_pdu(true).is_some() {}

    // The Retransmission Timer expiry sends the first poll (RetryCount := 1).
    pair.now = pair.now.wrapping_add(Duration::from_millis(2_500));
    pair.a.handle_timeout(pair.now);
    let polls = poll_all(&mut pair, true);
    assert_eq!(polls.len(), 1);
    assert!(ertm::poll(&polls[0].2));

    // Exceed the finite retry limit that would close a MaxTransmit=3 channel:
    // every Monitor expiry resends the poll and the channel stays open.
    for expected in 1..=6 {
        pair.now = pair.now.wrapping_add(Duration::from_millis(12_100));
        pair.a.handle_timeout(pair.now);
        let polls = poll_all(&mut pair, true);
        assert_eq!(polls.len(), 1, "the poll was not resent");
        assert!(ertm::poll(&polls[0].2));
        assert_eq!(pair.a.l2cap_reliability_totals().monitor_timeouts, expected);
        assert_eq!(pair.a.l2cap_reliability_totals().max_transmit_exceeded, 0);
        assert!(
            pair.a.l2cap_channel(cid_a).is_some(),
            "the channel closed despite MaxTransmit = 0 (infinite)"
        );
    }
}

#[test]
fn peer_max_transmit_overrides_the_local_preference() {
    let sdu = [0x5au8; 150];
    // Our local preference allows one transmission; the peer's Configure
    // Request asks for five. §5.4 binds the receiver of the option to the
    // sender's value, so A must allow the peer's five transmissions.
    let a_params = params(4, 64, 1, 200, 1_000);
    let b_params = params(4, 64, 5, 200, 1_000);
    let (mut pair, cid_a, _) = establish_pair_with(1024, a_params, b_params);
    pair.a.l2cap_send(cid_a, &sdu).unwrap();
    while pair.poll_pdu(true).is_some() {}

    // The Retransmission Timer expiry sends the first poll (RetryCount := 1).
    pair.now = pair.now.wrapping_add(Duration::from_millis(2_500));
    pair.a.handle_timeout(pair.now);
    let polls = poll_all(&mut pair, true);
    assert_eq!(polls.len(), 1);
    assert!(ertm::poll(&polls[0].2));

    // Four Monitor expiries resend the poll and keep the channel open. With the
    // local preference (1) it would already have closed on the first one.
    for expected in 1..5 {
        pair.now = pair.now.wrapping_add(Duration::from_millis(12_100));
        pair.a.handle_timeout(pair.now);
        let polls = poll_all(&mut pair, true);
        assert_eq!(polls.len(), 1, "the poll was not resent");
        assert!(ertm::poll(&polls[0].2));
        assert_eq!(pair.a.l2cap_reliability_totals().monitor_timeouts, expected);
        assert_eq!(pair.a.l2cap_reliability_totals().max_transmit_exceeded, 0);
        assert!(
            pair.a.l2cap_channel(cid_a).is_some(),
            "the channel closed before the peer's MaxTransmit was reached"
        );
    }

    // RetryCount reached the peer's MaxTransmit (5): the next expiry starts
    // the normal disconnection procedure.
    pair.now = pair.now.wrapping_add(Duration::from_millis(12_100));
    pair.a.handle_timeout(pair.now);
    let reason = complete_fatal_disconnection(&mut pair, true, cid_a);
    assert_eq!(reason, Status::CONNECTION_TIMEOUT);
    let totals = pair.a.l2cap_reliability_totals();
    assert_eq!(totals.max_transmit_exceeded, 1);
    assert_eq!(totals.monitor_timeouts, 5);
}

#[test]
fn peer_zero_max_transmit_overrides_a_finite_local_preference() {
    let sdu = [0x66u8; 150];
    // A finite local preference must not cap a peer that requested infinite
    // retransmissions (§5.4, CORE-ERTM-003).
    let a_params = params(4, 64, 2, 200, 1_000);
    let b_params = params(4, 64, 0, 200, 1_000);
    let (mut pair, cid_a, _) = establish_pair_with(1024, a_params, b_params);
    pair.a.l2cap_send(cid_a, &sdu).unwrap();
    while pair.poll_pdu(true).is_some() {}

    pair.now = pair.now.wrapping_add(Duration::from_millis(2_500));
    pair.a.handle_timeout(pair.now);
    let polls = poll_all(&mut pair, true);
    assert_eq!(polls.len(), 1);
    assert!(ertm::poll(&polls[0].2));

    // Exceed the local finite limit (2): the peer's zero keeps it infinite.
    for expected in 1..=6 {
        pair.now = pair.now.wrapping_add(Duration::from_millis(12_100));
        pair.a.handle_timeout(pair.now);
        let polls = poll_all(&mut pair, true);
        assert_eq!(polls.len(), 1, "the poll was not resent");
        assert!(ertm::poll(&polls[0].2));
        assert_eq!(pair.a.l2cap_reliability_totals().monitor_timeouts, expected);
        assert_eq!(pair.a.l2cap_reliability_totals().max_transmit_exceeded, 0);
        assert!(
            pair.a.l2cap_channel(cid_a).is_some(),
            "a finite local preference capped the peer's infinite MaxTransmit"
        );
    }
}

#[test]
fn flush_retransmits_the_sdu_with_its_original_sequence_numbers() {
    let sdu = [0x66u8; 150];
    let (mut pair, cid_a, cid_b) = establish_pair(1024, params(4, 64, 3, 200, 12_000));
    pair.a.l2cap_send(cid_a, &sdu).unwrap();
    let first = pair.poll_pdu(true).expect("no frame from A");
    let first_seq = ertm::tx_seq(&first.2);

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
        "affected range was not reported: {events:?}"
    );
    assert!(
        events
            .iter()
            .all(|event| !matches!(event, TestEvent::TxReady { .. })),
        "the retained SDU must not be released to the application: {events:?}"
    );

    // The flushed I-frame is retransmitted with its original TxSeq and the
    // remaining segments continue from there; no sequence number is skipped.
    let mut frames = Vec::new();
    while let Some(frame) = pair.poll_pdu(true) {
        frames.push(frame);
    }
    assert_eq!(frames.len(), 3, "expected the full SDU to be resent");
    for (index, frame) in frames.iter().enumerate() {
        assert!(!ertm::is_supervisory(&frame.2));
        assert_eq!(ertm::tx_seq(&frame.2), index as u8);
    }
    assert_eq!(ertm::tx_seq(&frames[0].2), first_seq);

    for frame in frames {
        pair.deliver(true, frame);
    }
    pair.pump();
    assert_eq!(
        received_on_b(&mut pair, cid_b).as_deref(),
        Some(sdu.as_slice()),
        "the retransmitted SDU did not reassemble"
    );
    assert!(pair.a.l2cap_channel(cid_a).is_some());
}

#[test]
fn teardown_releases_ertm_state() {
    let sdu = [0x22u8; 150];
    let (mut pair, cid_a, cid_b) = establish_pair(1024, params(2, 64, 3, 200, 12_000));
    pair.a.l2cap_send(cid_a, &sdu).unwrap();
    let _ = pair.poll_pdu(true).expect("no frame from A");

    let before = pair.a.l2cap_reliability_totals();
    pair.a.l2cap_disconnect(cid_a).unwrap();
    pair.pump();

    assert!(pair.a.l2cap_channel(cid_a).is_none());
    assert!(pair.b.l2cap_channel(cid_b).is_none());
    drain(&mut pair.a);
    drain(&mut pair.b);

    // The timers belonging to the removed channel are no longer deadlines.
    assert!(pair.a.next_deadline().is_none());
    pair.a
        .handle_timeout(pair.now.wrapping_add(Duration::from_secs(60)));

    let after = pair.a.l2cap_reliability_totals();
    assert!(after.retransmissions >= before.retransmissions);
    assert_eq!(after.monitor_timeouts, 0);
}

#[test]
fn remote_busy_is_honored_until_the_receiver_consumes() {
    let first = [0x10u8; 40];
    let second = [0x20u8; 40];
    let (mut pair, cid_a, cid_b) = establish_pair(1024, params(4, 64, 3, 200, 12_000));

    pair.a.l2cap_send(cid_a, &first).unwrap();
    pair.pump();
    // Do not drain B: the first SDU is still pending in the application buffer.
    pair.a.l2cap_send(cid_a, &second).unwrap();
    pair.pump();

    let info = pair.a.l2cap_channel(cid_a).unwrap();
    assert!(info.stalled, "remote-busy was not observable");

    // Consuming the first SDU frees the receiver and sends an RR, which
    // resumes the stalled transmitter.
    let events = drain(&mut pair.b);
    assert!(
        events
            .iter()
            .any(|event| matches!(event, TestEvent::Data { cid, data } if *cid == cid_b && data.as_slice() == first)),
        "the first SDU was not delivered"
    );
    pair.pump();

    // The busy-clear RR restarts the retransmission timer but does not by
    // itself retransmit the frame the peer discarded while busy.
    assert!(
        drain(&mut pair.b)
            .iter()
            .all(|event| !matches!(event, TestEvent::Data { .. })),
        "the busy-clear RR triggered an immediate retransmission"
    );
    assert_eq!(
        pair.a
            .l2cap_reliability_counters(cid_a)
            .unwrap()
            .retransmissions,
        0
    );

    // The restarted retransmission timer recovers the second SDU.
    pair.now = pair.now.wrapping_add(Duration::from_millis(2_500));
    pair.a.handle_timeout(pair.now);
    pair.b.handle_timeout(pair.now);
    pair.pump();

    let received = drain(&mut pair.b)
        .into_iter()
        .find_map(|event| match event {
            TestEvent::Data { cid, data } if cid == cid_b => Some(data),
            _ => None,
        })
        .expect("the second SDU did not recover after the retransmission timeout");
    assert_eq!(received, second);
}

#[test]
fn connection_loss_releases_ertm_state() {
    let sdu = [0x11u8; 150];
    let (mut pair, cid_a, _) = establish_pair(1024, params(2, 64, 3, 200, 12_000));
    pair.a.l2cap_send(cid_a, &sdu).unwrap();
    let _ = pair.poll_pdu(true).expect("no frame from A");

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

    let start = pair.poll_pdu(true).expect("no Start frame");
    let cont = pair.poll_pdu(true).expect("no Continue frame");
    let end = pair.poll_pdu(true).expect("no End frame");

    pair.b
        .handle_acl_data(pair.now, start.0, start.1, &start.2)
        .unwrap();

    // A complete ACL packet whose payload is shorter than its L2CAP length.
    // Reliable traffic is now sent as `FirstNonFlushable`, so mark this packet
    // `Complete` to exercise the unfragmented truncation check.
    let truncated = &cont.2[..cont.2.len() - 10];
    assert_eq!(
        pair.b
            .handle_acl_data(pair.now, cont.0, bt_core::PbFlag::Complete, truncated),
        Err(bt_core::Error::Malformed)
    );

    // The retransmitted Continue must start from the state after Start, not
    // from the partially appended truncated payload.
    pair.b
        .handle_acl_data(pair.now, cont.0, cont.1, &cont.2)
        .unwrap();
    pair.b
        .handle_acl_data(pair.now, end.0, end.1, &end.2)
        .unwrap();
    pair.pump();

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
    let mut pair = Pair::new(1024);
    pair.b
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::accepting(672),
        )
        .unwrap();
    let cid_a = pair
        .a
        .l2cap_connect(
            pair.now,
            pair.handle,
            bt_classic_core::Psm::new(PSM).unwrap(),
        )
        .unwrap();
    pair.pump();
    let cid_b = drain(&mut pair.b)
        .into_iter()
        .find_map(|event| match event {
            TestEvent::Opened { cid } => Some(cid),
            _ => None,
        })
        .expect("responder did not open the channel");

    pair.a.l2cap_send(cid_a, &[1, 2, 3]).unwrap();
    pair.pump();
    assert!(
        drain(&mut pair.b)
            .iter()
            .any(|event| matches!(event, TestEvent::Data { cid, .. } if *cid == cid_b))
    );

    let info = pair.a.l2cap_channel(cid_a).unwrap();
    assert!(!info.stalled);
    assert_eq!(info.reliability_counters, None);
    assert_eq!(pair.a.l2cap_reliability_counters(cid_a), None);
    assert_eq!(
        pair.a.l2cap_reliability_totals(),
        ReliabilityCounters::default()
    );
}

#[test]
fn corrupted_i_frame_is_dropped_and_recovered() {
    let sdu = [0x5au8; 150];
    let (mut pair, cid_a, cid_b) = establish_pair(1024, params(4, 64, 3, 200, 12_000));
    pair.a.l2cap_send(cid_a, &sdu).unwrap();

    let mut first = pair.poll_pdu(true).expect("no first frame");
    ertm::corrupt_fcs(&mut first.2);
    pair.deliver(true, first);

    assert_eq!(
        received_on_b(&mut pair, cid_b),
        None,
        "corrupt SDU delivered"
    );
    assert_eq!(
        pair.b.l2cap_reliability_counters(cid_b).unwrap().fcs_errors,
        1,
        "the FCS error was not counted"
    );
    assert!(
        pair.poll_pdu(false).is_none(),
        "the receiver acknowledged a corrupt frame"
    );

    // The retransmission timer recovers the dropped frame.
    pair.now = pair.now.wrapping_add(Duration::from_millis(2_500));
    pair.a.handle_timeout(pair.now);
    pair.pump();

    assert_eq!(
        received_on_b(&mut pair, cid_b).as_deref(),
        Some(sdu.as_slice()),
        "the retransmission did not recover the SDU"
    );
    assert!(
        pair.a
            .l2cap_reliability_counters(cid_a)
            .unwrap()
            .retransmissions
            > 0,
        "no retransmission was counted"
    );
    assert_eq!(
        pair.b.l2cap_reliability_counters(cid_b).unwrap().fcs_errors,
        1
    );
}

#[test]
fn corrupted_supervisory_frame_does_not_acknowledge() {
    let sdu = [0x33u8; 40];
    let (mut pair, cid_a, cid_b) = establish_pair(1024, params(4, 64, 3, 200, 12_000));
    pair.a.l2cap_send(cid_a, &sdu).unwrap();

    let frame = pair.poll_pdu(true).expect("no I-frame");
    pair.deliver(true, frame);

    // The receiver offers RR to acknowledge the SDU; corrupt it in flight.
    let mut rr = pair.poll_pdu(false).expect("no RR");
    assert!(ertm::is_supervisory(&rr.2));
    ertm::corrupt_fcs(&mut rr.2);
    pair.deliver(false, rr);

    assert_eq!(
        pair.a.l2cap_reliability_counters(cid_a).unwrap().fcs_errors,
        1,
        "the corrupt RR was not counted"
    );
    assert!(
        !drain(&mut pair.a)
            .iter()
            .any(|event| matches!(event, TestEvent::TxReady { .. })),
        "a corrupt RR acknowledged the SDU"
    );

    // The timer retransmits; the receiver discards the duplicate and acks.
    pair.now = pair.now.wrapping_add(Duration::from_millis(2_500));
    pair.a.handle_timeout(pair.now);
    pair.pump();

    assert!(
        drain(&mut pair.a)
            .iter()
            .any(|event| matches!(event, TestEvent::TxReady { cid } if *cid == cid_a)),
        "the SDU was never acknowledged after the corrupt RR"
    );
    let delivered: Vec<_> = drain(&mut pair.b)
        .into_iter()
        .filter_map(|event| match event {
            TestEvent::Data { cid, data } if cid == cid_b => Some(data),
            _ => None,
        })
        .collect();
    assert_eq!(delivered, vec![sdu.to_vec()], "duplicate SDU delivered");
}

#[test]
fn srej_is_emitted_for_a_gap_and_retransmits_from_the_requested_sequence() {
    let sdu: Vec<u8> = (0..300).map(|value| value as u8).collect();
    let (mut pair, cid_a, cid_b) = establish_pair(1024, params(8, 64, 3, 200, 12_000));
    pair.a.l2cap_send(cid_a, &sdu).unwrap();

    let frames = poll_all(&mut pair, true);
    assert_eq!(frames.len(), 5, "expected five I-frames");

    // Deliver the first frame and everything after the gap.
    pair.deliver(true, frames[0].clone());
    for frame in &frames[2..] {
        pair.deliver(true, frame.clone());
    }

    let srej = pair.poll_pdu(false).expect("no supervisory frame");
    assert_eq!(
        ertm::supervisory_function(&srej.2),
        Some(ertm::Supervisory::Srej),
        "the receiver did not request the missing sequence"
    );
    assert_eq!(ertm::req_seq(&srej.2), 1);

    pair.deliver(false, srej);
    let retransmission = pair.poll_pdu(true).expect("no retransmission");
    assert!(!ertm::is_supervisory(&retransmission.2));
    assert_eq!(
        ertm::tx_seq(&retransmission.2),
        1,
        "selective retransmission did not start at the rejected sequence"
    );
    pair.deliver(true, retransmission);
    pair.pump();

    assert_eq!(
        received_on_b(&mut pair, cid_b).as_deref(),
        Some(sdu.as_slice()),
        "the SREJ recovery did not reassemble the SDU"
    );
    assert_eq!(
        pair.a
            .l2cap_reliability_counters(cid_a)
            .unwrap()
            .retransmissions,
        4,
        "expected each discarded frame to be retransmitted once"
    );
}

#[test]
fn srej_without_poll_does_not_acknowledge_but_still_retransmits() {
    let sdu: Vec<u8> = (0..300).map(|value| value as u8).collect();
    let (mut pair, cid_a, _) = establish_pair(1024, params(8, 64, 3, 200, 12_000));
    pair.a.l2cap_send(cid_a, &sdu).unwrap();
    let frames = poll_all(&mut pair, true);
    assert_eq!(frames.len(), 5, "expected five I-frames");

    // §8.6.1.4: an SREJ with P=0 names a frame to resend without acknowledging
    // anything. Its ReqSeq must not move the sender's acknowledgement point.
    let srej = ertm::s_frame(cid_a.raw(), ertm::Supervisory::Srej, 1, false, false, true);
    inject(&mut pair, false, &srej);

    assert!(
        !drain(&mut pair.a)
            .iter()
            .any(|event| matches!(event, TestEvent::TxReady { .. })),
        "an SREJ(P=0) acknowledged the SDU"
    );

    let retransmission = pair.poll_pdu(true).expect("no selective retransmission");
    assert!(!ertm::is_supervisory(&retransmission.2));
    assert_eq!(ertm::tx_seq(&retransmission.2), 1);
    assert_eq!(
        pair.a
            .l2cap_reliability_counters(cid_a)
            .unwrap()
            .retransmissions,
        1
    );

    // A controller flush reports the frames lost after the acknowledgement
    // point. Nothing was acknowledged, so the whole SDU is still outstanding.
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
                last_seq: 4,
            } if *cid == cid_a
        )),
        "an SREJ(P=0) advanced ExpectedAckSeq: {events:?}"
    );
}

#[test]
fn srej_with_poll_acknowledges_up_to_req_seq() {
    let sdu: Vec<u8> = (0..300).map(|value| value as u8).collect();
    let (mut pair, cid_a, _) = establish_pair(1024, params(8, 64, 3, 200, 12_000));
    pair.a.l2cap_send(cid_a, &sdu).unwrap();
    let frames = poll_all(&mut pair, true);
    assert_eq!(frames.len(), 5, "expected five I-frames");

    // §8.6.1.4: with P=1 the frames up to ReqSeq-1 are acknowledged.
    let srej = ertm::s_frame(cid_a.raw(), ertm::Supervisory::Srej, 3, true, false, true);
    inject(&mut pair, false, &srej);

    // §8.6.5.6 `Retransmit-Requested-I-frame`: the poll is answered by F=1
    // on the retransmitted I-frame itself, not by a separate RR.
    let answer = poll_all(&mut pair, true);
    assert_eq!(
        answer.len(),
        1,
        "expected a single retransmission carrying F=1: {answer:?}"
    );
    assert!(!ertm::is_supervisory(&answer[0].2));
    assert_eq!(ertm::tx_seq(&answer[0].2), 3);
    assert!(
        ertm::final_bit(&answer[0].2),
        "the SREJ(P=1) poll was not answered with F=1 on the I-frame"
    );
    assert!(
        !drain(&mut pair.a)
            .iter()
            .any(|event| matches!(event, TestEvent::TxReady { .. })),
        "a partial acknowledgement completed the SDU"
    );

    // Only sequences 0..=2 were acknowledged, so the flush reports 3..=4.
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
                first_seq: 3,
                last_seq: 4,
            } if *cid == cid_a
        )),
        "an SREJ(P=1) did not acknowledge up to ReqSeq-1: {events:?}"
    );
}

#[test]
fn rr_after_srej_without_poll_acknowledges_normally() {
    let sdu: Vec<u8> = (0..300).map(|value| value as u8).collect();
    let (mut pair, cid_a, _) = establish_pair(1024, params(8, 64, 3, 200, 12_000));
    pair.a.l2cap_send(cid_a, &sdu).unwrap();
    let frames = poll_all(&mut pair, true);
    assert_eq!(frames.len(), 5, "expected five I-frames");

    // An SREJ(P=0) for sequence 3 leaves ExpectedAckSeq at 0.
    let srej = ertm::s_frame(cid_a.raw(), ertm::Supervisory::Srej, 3, false, false, true);
    inject(&mut pair, false, &srej);
    let retransmission = pair.poll_pdu(true).expect("no selective retransmission");
    assert_eq!(ertm::tx_seq(&retransmission.2), 3);

    // An RR that acknowledges only sequence 0 is therefore still valid. If the
    // SREJ(P=0) had moved ExpectedAckSeq to 3, this RR would be rejected as an
    // invalid ReqSeq.
    let rr = ertm::s_frame(cid_a.raw(), ertm::Supervisory::Rr, 1, false, false, true);
    inject(&mut pair, false, &rr);
    let info = pair.a.l2cap_channel(cid_a).expect("channel disappeared");
    assert_eq!(
        info.state,
        ChannelState::Open,
        "the RR after SREJ(P=0) was treated as an invalid ReqSeq"
    );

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
                first_seq: 1,
                last_seq: 4,
            } if *cid == cid_a
        )),
        "the RR after SREJ(P=0) did not acknowledge sequence 0: {events:?}"
    );
}

#[test]
fn rej_restarts_transmission_from_the_requested_sequence() {
    let sdu: Vec<u8> = (0..300).map(|value| value as u8).collect();
    let (mut pair, cid_a, cid_b) = establish_pair(1024, params(8, 64, 3, 200, 12_000));
    pair.a.l2cap_send(cid_a, &sdu).unwrap();

    let frames = poll_all(&mut pair, true);
    assert_eq!(frames.len(), 5, "expected five I-frames");

    // Acknowledge the first two frames so the sender's base advances to 2.
    for frame in &frames[..2] {
        pair.deliver(true, frame.clone());
    }
    pair.pump();

    // The peer asks for go-back-N from sequence 2.
    let rej = ertm::s_frame(cid_a.raw(), ertm::Supervisory::Rej, 2, false, false, true);
    inject(&mut pair, false, &rej);

    let retransmission = pair.poll_pdu(true).expect("no retransmission");
    assert_eq!(
        ertm::tx_seq(&retransmission.2),
        2,
        "REJ did not restart transmission at the requested sequence"
    );

    pair.deliver(true, retransmission);
    pair.pump();

    assert_eq!(
        received_on_b(&mut pair, cid_b).as_deref(),
        Some(sdu.as_slice()),
        "the REJ recovery did not reassemble the SDU"
    );
    assert_eq!(
        pair.a
            .l2cap_reliability_counters(cid_a)
            .unwrap()
            .retransmissions,
        3,
        "expected go-back-N over the three outstanding frames"
    );
}

#[test]
fn rej_retransmissions_respect_max_transmit() {
    let sdu = [0x33u8; 80];
    let (mut pair, cid_a, _) = establish_pair(1024, params(4, 64, 2, 200, 12_000));
    pair.a.l2cap_send(cid_a, &sdu).unwrap();
    while pair.poll_pdu(true).is_some() {}

    // The initial send already used one transmission, so one REJ may resend.
    let rej = ertm::s_frame(cid_a.raw(), ertm::Supervisory::Rej, 0, false, false, true);
    inject(&mut pair, false, &rej);
    let retransmissions = poll_all(&mut pair, true);
    assert!(!retransmissions.is_empty(), "no retransmission");
    assert_eq!(ertm::tx_seq(&retransmissions[0].2), 0);

    // The next REJ would be the third transmission of MaxTransmit = 2, so the
    // channel must close instead of retransmitting again (§8.6.5.9).
    inject(&mut pair, false, &rej);
    let reason = complete_fatal_disconnection(&mut pair, true, cid_a);
    assert_eq!(reason, Status::CONNECTION_TERMINATED_BY_LOCAL_HOST);
    assert_eq!(pair.a.l2cap_reliability_totals().max_transmit_exceeded, 1);
}

#[test]
fn polled_rej_sets_final_bit_on_the_first_retransmitted_iframe() {
    let sdu = [0x44u8; 80];
    let (mut pair, cid_a, _) = establish_pair(1024, params(4, 64, 3, 200, 12_000));
    pair.a.l2cap_send(cid_a, &sdu).unwrap();
    while pair.poll_pdu(true).is_some() {}

    let rej = ertm::s_frame(cid_a.raw(), ertm::Supervisory::Rej, 0, true, false, true);
    inject(&mut pair, false, &rej);

    // §8.6.5.6 `Retransmit-I-frames`: F=1 goes on the first retransmitted
    // I-frame, with no separate RR ahead of it.
    let answer = poll_all(&mut pair, true);
    assert!(!answer.is_empty(), "no retransmission was sent");
    assert!(
        !ertm::is_supervisory(&answer[0].2),
        "an RR answered the poll before the retransmission: {answer:?}"
    );
    assert!(
        ertm::final_bit(&answer[0].2),
        "the first retransmitted I-frame did not carry F=1"
    );
    assert!(
        answer[1..].iter().all(|packet| !ertm::final_bit(&packet.2)),
        "a later frame in the same recovery carried F=1"
    );
}

#[test]
fn sequence_numbers_wrap_after_sixty_four_frames() {
    let (mut pair, cid_a, cid_b) = establish_pair(1024, params(8, 64, 3, 200, 12_000));
    let mut received = Vec::new();

    for index in 0..100u16 {
        let payload = [index as u8, (index >> 8) as u8];
        let mut attempts = 0;
        loop {
            match pair.a.l2cap_send(cid_a, &payload) {
                Ok(()) => break,
                Err(bt_core::Error::WouldBlock) => {
                    pair.pump();
                    attempts += 1;
                    assert!(attempts < 16, "transmit buffer never freed");
                }
                Err(error) => panic!("send failed: {error:?}"),
            }
        }
        pair.pump();
        if let Some(data) = received_on_b(&mut pair, cid_b) {
            received.push(data);
        }
        // Consume TxReady and the other initiator events.
        drain(&mut pair.a);
    }

    let expected: Vec<Vec<u8>> = (0..100u16)
        .map(|index| vec![index as u8, (index >> 8) as u8])
        .collect();
    assert_eq!(
        received, expected,
        "SDUs were not delivered across the wrap"
    );

    let counters = pair.a.l2cap_reliability_counters(cid_a).unwrap();
    assert_eq!(counters.retransmissions, 0);
    assert_eq!(counters.sequence_errors, 0);
}

#[test]
fn asymmetric_mps_and_window_are_applied_per_direction() {
    // A receives 100-byte payloads; B receives 32-byte payloads. A may have two
    // frames outstanding, while B may have eight.
    let a_params = params(8, 32, 3, 200, 12_000);
    let b_params = params(2, 100, 3, 200, 12_000);
    let (mut pair, cid_a, cid_b) = establish_pair_with(1024, a_params, b_params);

    let sdu: Vec<u8> = (0..250u8).collect();

    // A segments at B's MPS and is bounded by B's window. A Start frame
    // carries a full MPS of SDU data plus the two-octet SDU Length prefix.
    pair.a.l2cap_send(cid_a, &sdu).unwrap();
    let frames = poll_all(&mut pair, true);
    assert_eq!(frames.len(), 2, "the peer's TX window was not applied");
    assert_eq!(ertm::information_len(&frames[0].2, true), 102);
    assert_eq!(ertm::information_len(&frames[1].2, true), 100);
    for frame in frames {
        pair.deliver(true, frame);
    }
    pair.pump();
    assert_eq!(
        received_on_b(&mut pair, cid_b).as_deref(),
        Some(sdu.as_slice()),
        "the receiver's MPS was not used for segmentation"
    );

    // B segments at A's MPS, which is smaller than its own. Any supervisory
    // frame queued from the previous transfer is delivered first.
    pair.b.l2cap_send(cid_b, &sdu).unwrap();
    let first = loop {
        let packet = pair.poll_pdu(false).expect("no frame from B");
        if !ertm::is_supervisory(&packet.2) {
            break packet;
        }
        pair.deliver(false, packet);
    };
    assert_eq!(ertm::information_len(&first.2, true), 34);
    pair.deliver(false, first);
    pair.pump();
    assert_eq!(
        received_on_a(&mut pair, cid_a).as_deref(),
        Some(sdu.as_slice()),
        "the sender did not use the peer's MPS"
    );
}

#[test]
fn sdu_size_boundaries_are_handled() {
    let (mut pair, cid_a, cid_b) = establish_pair(1024, params(8, 64, 3, 200, 12_000));

    let cases: Vec<Vec<u8>> = vec![
        Vec::new(),
        vec![0x11; 64],  // exactly MPS
        vec![0x22; 65],  // MPS + 1
        vec![0x33; 672], // exactly MTU
    ];
    for case in &cases {
        pair.a.l2cap_send(cid_a, case).unwrap();
        pair.pump();
        assert_eq!(
            received_on_b(&mut pair, cid_b).as_deref(),
            Some(case.as_slice()),
            "failed for an SDU of {} octets",
            case.len()
        );
        drain(&mut pair.a);
    }

    assert_eq!(
        pair.a.l2cap_send(cid_a, &vec![0u8; 673]),
        Err(bt_core::Error::BufferTooSmall),
        "an SDU larger than the MTU was accepted"
    );

    // The rejected send must not corrupt the channel.
    pair.a.l2cap_send(cid_a, &[0x44; 10]).unwrap();
    pair.pump();
    assert_eq!(
        received_on_b(&mut pair, cid_b).as_deref(),
        Some([0x44u8; 10].as_slice())
    );
}

/// Builds the options of a peer Configure Request for ERTM with `ertm`.
fn ertm_reconfiguration_options(params: Params) -> Vec<u8> {
    let retransmission = params.ertm.retransmission_timeout.to_le_bytes();
    let monitor = params.ertm.monitor_timeout.to_le_bytes();
    let mps = params.segmented.mps.to_le_bytes();
    let mut options = Vec::new();
    options.extend_from_slice(&[0x01, 0x02]); // MTU
    options.extend_from_slice(&672u16.to_le_bytes());
    options.extend_from_slice(&[
        0x04,
        0x09,
        0x03,
        params.ertm.tx_window,
        params.ertm.max_transmit,
        retransmission[0],
        retransmission[1],
        monitor[0],
        monitor[1],
        mps[0],
        mps[1],
    ]);
    options.extend_from_slice(&[0x05, 0x01, u8::from(params.segmented.fcs)]);
    options
}

/// Injects a peer Configure Request naming `local_cid` and returns a's outgoing
/// PDUs (the response first, then the reverse request when one is sent).
fn inject_ertm_reconfiguration(
    pair: &mut Pair,
    local_cid: ChannelId,
    params: Params,
) -> Vec<Packet> {
    let mut data = Vec::new();
    data.extend_from_slice(&local_cid.raw().to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&ertm_reconfiguration_options(params));
    let command = signal_command(0x04, 60, &data);
    inject(pair, false, &l2cap_pdu(SIGNALING_CID, &command));
    poll_all(pair, true)
}

/// §5.4: an ERTM reconfiguration after OPEN may change the Retransmission and
/// Monitor timeouts. The accepted values are applied to the live channel and
/// advertised in the positive response.
#[test]
fn post_open_reconfiguration_applies_timeout_changes() {
    let (mut pair, cid_a, _cid_b) =
        establish_pair_with(1024, params(8, 64, 3, 200, 12_000), params(8, 64, 3, 0, 0));
    assert_eq!(
        pair.a
            .l2cap_channel(cid_a)
            .unwrap()
            .ertm
            .unwrap()
            .retransmission_timeout,
        200
    );

    let packets = inject_ertm_reconfiguration(&mut pair, cid_a, params(8, 64, 3, 5_000, 12_000));
    assert_eq!(
        packets.len(),
        2,
        "expected a response and a reverse request"
    );
    let response = &packets[0].2;
    assert_eq!(response[4], 0x05, "not a Configure Response");
    assert_eq!(
        u16::from_le_bytes([response[12], response[13]]),
        0,
        "the timeout change must be accepted"
    );
    // MTU option (14..18) then the RFC option: type, length, mode, tx window,
    // max transmit, retransmission timeout, monitor timeout, MPS.
    let rfc = &response[18..29];
    assert_eq!(rfc[0], 0x04, "not a Retransmission and Flow Control option");
    assert_eq!(
        u16::from_le_bytes([rfc[5], rfc[6]]),
        5_000,
        "the response must advertise the applied Retransmission timeout"
    );

    // Complete the reverse direction so the channel returns to OPEN.
    let reverse = &packets[1].2;
    assert_eq!(reverse[4], 0x04, "not a Configure Request");
    let mut acceptance = Vec::new();
    acceptance.extend_from_slice(&cid_a.raw().to_le_bytes());
    acceptance.extend_from_slice(&0u16.to_le_bytes());
    acceptance.extend_from_slice(&0u16.to_le_bytes());
    let command = signal_command(0x05, reverse[5], &acceptance);
    inject(&mut pair, false, &l2cap_pdu(SIGNALING_CID, &command));
    drain(&mut pair.a);

    let info = pair.a.l2cap_channel(cid_a).expect("channel survives");
    assert_eq!(info.state, ChannelState::Open);
    assert_eq!(
        info.ertm.unwrap().retransmission_timeout,
        5_000,
        "the live channel must use the renegotiated Retransmission timeout"
    );
    assert_eq!(info.ertm.unwrap().monitor_timeout, 12_000);
}

/// §5.4: any other ERTM parameter is fixed after OPEN. A reconfiguration that
/// changes one is refused and the channel keeps its previous values.
#[test]
fn post_open_reconfiguration_rejects_a_tx_window_change() {
    let (mut pair, cid_a, _cid_b) =
        establish_pair_with(1024, params(8, 64, 3, 200, 12_000), params(8, 64, 3, 0, 0));
    let before = pair.a.l2cap_channel(cid_a).unwrap();

    let packets = inject_ertm_reconfiguration(&mut pair, cid_a, params(4, 64, 3, 5_000, 12_000));
    assert_eq!(
        packets.len(),
        1,
        "a refused request must not start a reconfiguration"
    );
    let response = &packets[0].2;
    assert_eq!(response[4], 0x05, "not a Configure Response");
    assert_eq!(
        u16::from_le_bytes([response[12], response[13]]),
        0x0001,
        "the changed parameter must be refused"
    );
    assert_eq!(
        response[14], 0x04,
        "the rejection must propose acceptable ERTM values"
    );

    let info = pair.a.l2cap_channel(cid_a).expect("channel survives");
    assert_eq!(info.state, ChannelState::Open);
    assert_eq!(
        info.ertm, before.ertm,
        "the local parameters must not change"
    );
    assert_eq!(
        info.remote_ertm, before.remote_ertm,
        "the peer parameters must not change"
    );
}
