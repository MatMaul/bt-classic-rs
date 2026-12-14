//! Multi-channel L2CAP plumbing through the public stack API.
//!
//! The tests drive two sans-IO stacks over a simulated ACL link and exercise
//! several independent channels to the same PSM on one connection: mixed
//! Basic/ERTM modes, interleaved data, independent ERTM windows and timers,
//! per-channel teardown, link loss, and channel-table exhaustion.

mod support;

use bt_classic_core::{
    ChannelId, ChannelState, DefaultHost, ErtmParams, Event, L2capChannelParams, L2capMode,
    L2capModeMask, PsmPolicy, SegmentedParams,
};
use bt_core::{Duration, PbFlag, Status};
use support::stack::Pair;

/// A single PSM shared by every channel, as AVDTP does for signaling and media.
const PSM: u16 = 0x0019;

#[derive(Debug, PartialEq, Eq)]
enum TestEvent {
    Request { cid: ChannelId, psm: u16 },
    Opened { cid: ChannelId, psm: u16 },
    Data { cid: ChannelId, data: Vec<u8> },
    Closed { cid: ChannelId, reason: Status },
    TxReady { cid: ChannelId },
    Other,
}

fn drain(stack: &mut DefaultHost) -> Vec<TestEvent> {
    let mut events = Vec::new();
    while let Some(event) = stack.poll_event() {
        events.push(match event {
            Event::L2capChannelRequest { cid, psm, .. } => TestEvent::Request { cid, psm },
            Event::L2capChannelOpened { cid, psm, .. } => TestEvent::Opened { cid, psm },
            Event::L2capData { cid, data, .. } => TestEvent::Data {
                cid,
                data: data.to_vec(),
            },
            Event::L2capChannelClosed { cid, reason, .. } => TestEvent::Closed { cid, reason },
            Event::L2capTxReady { cid } => TestEvent::TxReady { cid },
            _ => TestEvent::Other,
        });
    }
    events
}

fn ertm_params(tx_window: u8, retransmission_timeout: u16) -> ErtmParams {
    ErtmParams {
        tx_window,
        max_transmit: 3,
        retransmission_timeout,
        monitor_timeout: 12_000,
    }
}

fn new_pair(acl_mtu: u16) -> Pair {
    let mut pair = Pair::new(acl_mtu);

    // The responder accepts each channel explicitly so a test can pick Basic
    // or ERTM per channel even though all channels share the PSM.
    pair.b
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::manual(672).with_accept_modes(L2capModeMask::ALL),
        )
        .unwrap();

    pair
}

/// Opens one outbound channel to [`PSM`] and accepts it with `params`.
fn open_channel(pair: &mut Pair, params: L2capChannelParams) -> (ChannelId, ChannelId) {
    let cid_a = pair
        .a
        .l2cap_connect_with_params(
            pair.now,
            pair.handle,
            bt_classic_core::Psm::new(PSM).unwrap(),
            params,
        )
        .unwrap();
    pair.pump();

    let request_cid = drain(&mut pair.b)
        .into_iter()
        .find_map(|event| match event {
            TestEvent::Request { cid, psm } => {
                assert_eq!(psm, PSM);
                Some(cid)
            }
            _ => None,
        })
        .expect("responder did not receive a channel request");

    pair.b
        .l2cap_accept_with_params(request_cid, params)
        .unwrap();
    pair.pump();

    let cid_b = drain(&mut pair.b)
        .into_iter()
        .find_map(|event| match event {
            TestEvent::Opened { cid, psm } => {
                assert_eq!(psm, PSM);
                Some(cid)
            }
            _ => None,
        })
        .expect("responder did not open the channel");

    assert_eq!(request_cid, cid_b);
    assert!(
        drain(&mut pair.a)
            .into_iter()
            .any(|event| matches!(event, TestEvent::Opened { cid, .. } if cid == cid_a)),
        "initiator did not report the channel as opened"
    );

    let info_a = pair.a.l2cap_channel(cid_a).unwrap();
    let info_b = pair.b.l2cap_channel(cid_b).unwrap();
    assert_eq!(info_a.state, ChannelState::Open);
    assert_eq!(info_b.state, ChannelState::Open);
    assert_eq!(info_a.psm, PSM);
    assert_eq!(info_b.psm, PSM);
    assert_eq!(info_a.mode, params.mode);
    assert_eq!(info_b.mode, params.mode);

    (cid_a, cid_b)
}

/// Sends one SDU and asserts it is delivered on the peer's matching channel.
fn send_and_expect(
    pair: &mut Pair,
    from_a: bool,
    send_cid: ChannelId,
    expect_cid: ChannelId,
    payload: &[u8],
) {
    let sender = if from_a { &mut pair.a } else { &mut pair.b };
    sender.l2cap_send(send_cid, payload).unwrap();
    pair.pump();

    let receiver = if from_a { &mut pair.b } else { &mut pair.a };
    let events = drain(receiver);
    assert!(
        events.iter().any(|event| matches!(
            event,
            TestEvent::Data { cid, data } if *cid == expect_cid && data.as_slice() == payload
        )),
        "SDU was not delivered on the expected channel: {events:?}"
    );

    // Keep the sender's event queue drained as well.
    let sender = if from_a { &mut pair.a } else { &mut pair.b };
    drain(sender);
}

fn basic(mtu: u16) -> L2capChannelParams {
    L2capChannelParams::basic(mtu)
}

fn ertm(mtu: u16, params: ErtmParams) -> L2capChannelParams {
    L2capChannelParams::enhanced_retransmission(mtu, SegmentedParams { mps: 64, fcs: true }, params)
}

#[test]
fn two_basic_channels_to_the_same_psm_are_independent() {
    let mut pair = new_pair(1024);

    let (cid_a1, cid_b1) = open_channel(&mut pair, basic(672));
    let (cid_a2, cid_b2) = open_channel(&mut pair, basic(672));

    assert_ne!(cid_a1, cid_a2, "channel identifiers must be unique");
    assert_ne!(cid_b1, cid_b2, "channel identifiers must be unique");
    assert_eq!(pair.a.l2cap_channels().count(), 2);
    assert_eq!(pair.b.l2cap_channels().count(), 2);

    send_and_expect(&mut pair, true, cid_a1, cid_b1, b"first channel");
    send_and_expect(&mut pair, true, cid_a2, cid_b2, b"second channel");
    send_and_expect(&mut pair, false, cid_b2, cid_a2, b"reply on second");

    // Closing one channel must not disturb its sibling.
    pair.a.l2cap_disconnect(cid_a2).unwrap();
    pair.pump();

    assert!(pair.a.l2cap_channel(cid_a2).is_none());
    assert!(pair.b.l2cap_channel(cid_b2).is_none());
    assert_eq!(
        pair.a.l2cap_channel(cid_a1).map(|info| info.state),
        Some(ChannelState::Open)
    );
    assert_eq!(
        pair.b.l2cap_channel(cid_b1).map(|info| info.state),
        Some(ChannelState::Open)
    );
    assert!(
        drain(&mut pair.b)
            .into_iter()
            .any(|event| matches!(event, TestEvent::Closed { cid, .. } if cid == cid_b2))
    );
    drain(&mut pair.a);

    send_and_expect(&mut pair, true, cid_a1, cid_b1, b"still alive");

    // The signaling channel is unaffected: a third channel still opens and
    // receives a fresh CID.
    let (cid_a3, cid_b3) = open_channel(&mut pair, basic(672));
    assert_ne!(cid_a3, cid_a1);
    assert_ne!(cid_a3, cid_a2);
    send_and_expect(&mut pair, true, cid_a3, cid_b3, b"third channel");
}

#[test]
fn channels_resolve_mode_and_parameters_per_channel() {
    let mut pair = new_pair(1024);

    let basic_params = basic(672);
    let params = ertm_params(4, 200);
    let (cid_basic, cid_basic_peer) = open_channel(&mut pair, basic_params);
    let (cid_ertm, cid_ertm_peer) = open_channel(&mut pair, ertm(672, params));

    let basic_info = pair.a.l2cap_channel(cid_basic).unwrap();
    let ertm_info = pair.a.l2cap_channel(cid_ertm).unwrap();
    assert_eq!(basic_info.psm, PSM);
    assert_eq!(ertm_info.psm, PSM);
    assert_eq!(basic_info.mode, L2capMode::Basic);
    assert_eq!(ertm_info.mode, L2capMode::EnhancedRetransmission);
    assert!(basic_info.ertm.is_none());
    assert_eq!(ertm_info.ertm.map(|params| params.tx_window), Some(4));
    assert_eq!(
        pair.b.l2cap_channel(cid_ertm_peer).unwrap().mode,
        L2capMode::EnhancedRetransmission
    );

    // Both modes coexist on one connection and exchange data independently.
    send_and_expect(&mut pair, true, cid_basic, cid_basic_peer, b"basic");
    send_and_expect(&mut pair, true, cid_ertm, cid_ertm_peer, b"ertm");
    send_and_expect(&mut pair, false, cid_ertm_peer, cid_ertm, b"ertm reply");
    send_and_expect(&mut pair, false, cid_basic_peer, cid_basic, b"basic reply");
}

#[test]
fn ertm_channels_have_independent_transmit_windows() {
    let mut pair = new_pair(1024);

    // A one-frame window on the first channel and a wider window on the
    // second, both carrying three-frame SDUs.
    let (cid_a1, cid_b1) = open_channel(&mut pair, ertm(672, ertm_params(1, 200)));
    let (cid_a2, cid_b2) = open_channel(&mut pair, ertm(672, ertm_params(4, 200)));

    let sdu1 = [0x11u8; 150];
    let sdu2 = [0x22u8; 150];
    pair.a.l2cap_send(cid_a1, &sdu1).unwrap();
    pair.a.l2cap_send(cid_a2, &sdu2).unwrap();

    // The first frame fills the one-frame window of the first channel. Its
    // stall must not prevent the second channel from transmitting.
    let first = pair.poll_pdu(true).expect("the first channel did not send");
    let second = pair
        .poll_pdu(true)
        .expect("the second channel was blocked by its sibling");
    assert!(first.2.len() <= 1024 && second.2.len() <= 1024);

    let info1 = pair.a.l2cap_channel(cid_a1).unwrap();
    assert!(info1.stalled, "the one-frame window was not stalled");
    assert_eq!(
        info1
            .reliability_counters
            .map(|counters| counters.window_stalls),
        Some(1)
    );
    assert_eq!(
        pair.a
            .l2cap_channel(cid_a2)
            .unwrap()
            .reliability_counters
            .map(|counters| counters.window_stalls),
        Some(0)
    );

    // Releasing the first frame unblocks the first channel while the second
    // keeps its own state.
    pair.deliver(true, first);
    pair.deliver(true, second);
    pair.pump();

    let events = drain(&mut pair.b);
    assert!(
        events.iter().any(|event| matches!(
            event,
            TestEvent::Data { cid, data } if *cid == cid_b1 && data.as_slice() == sdu1
        )),
        "first channel SDU was not delivered: {events:?}"
    );
    assert!(
        events.iter().any(|event| matches!(
            event,
            TestEvent::Data { cid, data } if *cid == cid_b2 && data.as_slice() == sdu2
        )),
        "second channel SDU was not delivered: {events:?}"
    );
    drain(&mut pair.a);
}

#[test]
fn ertm_channels_have_independent_timers() {
    let mut pair = new_pair(1024);

    // The first channel gets the 2 s ACL-U floor for its zero request value;
    // the second asks for a longer 5 s timeout.
    let (cid_a1, cid_b1) = open_channel(&mut pair, ertm(672, ertm_params(2, 0)));
    let (cid_a2, cid_b2) = open_channel(&mut pair, ertm(672, ertm_params(2, 5_000)));

    let sdu1 = [0x33u8; 32];
    let sdu2 = [0x44u8; 32];
    pair.a.l2cap_send(cid_a1, &sdu1).unwrap();
    pair.a.l2cap_send(cid_a2, &sdu2).unwrap();

    // Drop the initial frames to force both channels into retransmission.
    let _ = pair.poll_pdu(true).expect("first channel did not send");
    let _ = pair.poll_pdu(true).expect("second channel did not send");

    // 2.5 s: only the first channel's retransmission timer has expired.
    pair.now = pair.now.wrapping_add(Duration::from_millis(2_500));
    pair.a.handle_timeout(pair.now);
    let retransmission = pair
        .poll_pdu(true)
        .expect("the first channel did not retransmit");
    pair.deliver(true, retransmission);
    pair.pump();

    assert_eq!(
        pair.a
            .l2cap_reliability_counters(cid_a1)
            .map(|counters| counters.retransmissions),
        Some(1)
    );
    assert_eq!(
        pair.a
            .l2cap_reliability_counters(cid_a2)
            .map(|counters| counters.retransmissions),
        Some(0)
    );
    assert!(
        drain(&mut pair.b)
            .into_iter()
            .any(|event| matches!(event, TestEvent::Data { cid, data } if cid == cid_b1 && data.as_slice() == sdu1))
    );
    drain(&mut pair.a);

    // 5.5 s: the second channel's timer expires independently.
    pair.now = pair.now.wrapping_add(Duration::from_millis(3_000));
    pair.a.handle_timeout(pair.now);
    let retransmission = pair
        .poll_pdu(true)
        .expect("the second channel did not retransmit");
    pair.deliver(true, retransmission);
    pair.pump();

    assert_eq!(
        pair.a
            .l2cap_reliability_counters(cid_a1)
            .map(|counters| counters.retransmissions),
        Some(1),
        "the first channel retransmitted again without a new timeout"
    );
    assert_eq!(
        pair.a
            .l2cap_reliability_counters(cid_a2)
            .map(|counters| counters.retransmissions),
        Some(1)
    );
    assert!(
        drain(&mut pair.b)
            .into_iter()
            .any(|event| matches!(event, TestEvent::Data { cid, data } if cid == cid_b2 && data.as_slice() == sdu2))
    );
    drain(&mut pair.a);
}

#[test]
fn closing_one_ertm_channel_keeps_its_sibling_usable() {
    let mut pair = new_pair(1024);

    let (cid_a1, cid_b1) = open_channel(&mut pair, ertm(672, ertm_params(2, 200)));
    let (cid_a2, cid_b2) = open_channel(&mut pair, ertm(672, ertm_params(2, 200)));

    send_and_expect(&mut pair, true, cid_a1, cid_b1, b"before close");
    send_and_expect(&mut pair, true, cid_a2, cid_b2, b"before close too");

    pair.a.l2cap_disconnect(cid_a1).unwrap();
    pair.pump();

    assert!(pair.a.l2cap_channel(cid_a1).is_none());
    assert!(pair.b.l2cap_channel(cid_b1).is_none());
    assert_eq!(
        pair.a.l2cap_channel(cid_a2).map(|info| info.state),
        Some(ChannelState::Open)
    );
    assert_eq!(
        pair.b.l2cap_channel(cid_b2).map(|info| info.state),
        Some(ChannelState::Open)
    );

    let closed = drain(&mut pair.b);
    assert!(
        closed
            .iter()
            .any(|event| matches!(event, TestEvent::Closed { cid, .. } if *cid == cid_b1)),
        "the peer did not report the closed sibling: {closed:?}"
    );
    assert!(
        !closed
            .iter()
            .any(|event| matches!(event, TestEvent::Closed { cid, .. } if *cid == cid_b2)),
        "closing one channel closed its sibling"
    );
    drain(&mut pair.a);

    send_and_expect(&mut pair, false, cid_b2, cid_a2, b"survived");
}

#[test]
fn disconnect_is_deferred_while_a_sibling_configures() {
    let mut pair = new_pair(1024);
    let (cid_a1, cid_b1) = open_channel(&mut pair, basic(672));

    // Start a second channel and let the responder accept it.
    let cid_a2 = pair
        .a
        .l2cap_connect_with_params(
            pair.now,
            pair.handle,
            bt_classic_core::Psm::new(PSM).unwrap(),
            basic(672),
        )
        .unwrap();
    pair.pump();
    let request_cid = drain(&mut pair.b)
        .into_iter()
        .find_map(|event| match event {
            TestEvent::Request { cid, .. } => Some(cid),
            _ => None,
        })
        .expect("the sibling request was not delivered");
    pair.b.l2cap_accept(request_cid).unwrap();

    // Deliver only the Connection Response, so the sibling's Configure
    // Request becomes the outstanding signaling transaction.
    let response = pair.poll_pdu(false).expect("no Connection Response");
    pair.deliver(false, response);
    assert_eq!(
        pair.a.l2cap_channel(cid_a2).map(|info| info.state),
        Some(ChannelState::Config)
    );

    // Closing the first channel must be deferred, not dropped locally, or the
    // peer would keep a stale channel open.
    pair.a.l2cap_disconnect(cid_a1).unwrap();
    assert_eq!(
        pair.a.l2cap_channel(cid_a1).map(|info| info.state),
        Some(ChannelState::WaitDisconnect)
    );

    pair.pump();

    assert!(pair.a.l2cap_channel(cid_a1).is_none());
    assert!(
        pair.b.l2cap_channel(cid_b1).is_none(),
        "the peer never received the deferred disconnect"
    );

    // The sibling completed its own handshake afterwards.
    assert_eq!(
        pair.a.l2cap_channel(cid_a2).map(|info| info.state),
        Some(ChannelState::Open)
    );
    assert_eq!(
        pair.b.l2cap_channel(request_cid).map(|info| info.state),
        Some(ChannelState::Open)
    );
    drain(&mut pair.a);
    drain(&mut pair.b);
}

#[test]
fn disconnect_uses_the_peer_cid_with_asymmetric_identifiers() {
    let mut pair = new_pair(1024);

    // A rejected connection still consumes a local CID on the initiator, so
    // the two stacks no longer allocate matching identifiers for the next
    // channel. `0x0EFF` is a valid fixed PSM that neither stack registered.
    let rejected = pair
        .a
        .l2cap_connect_with_params(
            pair.now,
            pair.handle,
            bt_classic_core::Psm::new(0x0eff).unwrap(),
            basic(672),
        )
        .unwrap();
    pair.pump();
    assert!(pair.a.l2cap_channel(rejected).is_none());
    drain(&mut pair.a);
    drain(&mut pair.b);

    let (cid_a, cid_b) = open_channel(&mut pair, basic(672));
    assert_ne!(cid_a, cid_b, "the test needs asymmetric CIDs");

    pair.a.l2cap_disconnect(cid_a).unwrap();
    pair.pump();

    assert!(
        pair.a.l2cap_channel(cid_a).is_none(),
        "the initiator did not close the channel"
    );
    assert!(
        pair.b.l2cap_channel(cid_b).is_none(),
        "the peer did not resolve the Disconnection Request to its own CID"
    );
    assert_eq!(pair.a.l2cap_protocol_errors(), 0);
    assert_eq!(pair.b.l2cap_protocol_errors(), 0);
}

#[test]
fn signaling_stays_basic_while_ertm_channels_are_open() {
    let mut pair = new_pair(1024);
    let (cid_a1, _) = open_channel(&mut pair, ertm(672, ertm_params(2, 200)));
    let (cid_a2, _) = open_channel(&mut pair, ertm(672, ertm_params(4, 200)));

    // Echo on the fixed signaling channel while both ERTM channels are open.
    let echo = [0x08u8, 0x33, 0x02, 0x00, 0xaa, 0xbb];
    let mut pdu = Vec::new();
    pdu.extend_from_slice(&(echo.len() as u16).to_le_bytes());
    pdu.extend_from_slice(&0x0001u16.to_le_bytes());
    pdu.extend_from_slice(&echo);
    pair.a
        .handle_acl_data(pair.now, pair.handle, PbFlag::Complete, &pdu)
        .unwrap();

    let response = pair.poll_pdu(true).expect("no Echo Response was sent");
    let response = response.2;
    assert_eq!(response[4], 0x09, "expected an Echo Response");
    assert_eq!(response[5], 0x33, "the identifier was not echoed");
    assert_eq!(&response[8..], &[0xaa, 0xbb]);

    // The ERTM channels are untouched and still use dynamic CIDs.
    assert!(cid_a1.raw() >= 0x0040);
    assert!(cid_a2.raw() >= 0x0040);
    assert_eq!(
        pair.a.l2cap_channel(cid_a1).map(|info| info.mode),
        Some(L2capMode::EnhancedRetransmission)
    );
    assert_eq!(
        pair.a.l2cap_channel(cid_a2).map(|info| info.mode),
        Some(L2capMode::EnhancedRetransmission)
    );
}

#[test]
fn link_loss_closes_every_channel_on_both_sides() {
    let mut pair = new_pair(1024);

    let (cid_basic, _) = open_channel(&mut pair, basic(672));
    let (cid_ertm, _) = open_channel(&mut pair, ertm(672, ertm_params(2, 200)));
    assert_eq!(pair.a.l2cap_channels().count(), 2);

    pair.ca.disconnection_complete(
        &mut pair.a,
        pair.now,
        Status::SUCCESS,
        pair.handle,
        Status::REMOTE_USER_TERMINATED_CONNECTION,
    );
    pair.cb.disconnection_complete(
        &mut pair.b,
        pair.now,
        Status::SUCCESS,
        pair.handle,
        Status::REMOTE_USER_TERMINATED_CONNECTION,
    );

    assert_eq!(pair.a.l2cap_channels().count(), 0);
    assert_eq!(pair.b.l2cap_channels().count(), 0);
    assert!(pair.a.l2cap_channel(cid_basic).is_none());
    assert!(pair.a.l2cap_channel(cid_ertm).is_none());
    assert!(pair.a.next_deadline().is_none());
    assert!(pair.b.next_deadline().is_none());

    let events = drain(&mut pair.a);
    assert!(
        events
            .iter()
            .any(|event| matches!(event, TestEvent::Closed { cid, .. } if *cid == cid_basic))
    );
    assert!(
        events
            .iter()
            .any(|event| matches!(event, TestEvent::Closed { cid, .. } if *cid == cid_ertm))
    );
}

#[test]
fn channel_table_exhaustion_is_deterministic() {
    let mut pair = new_pair(1024);

    // One PSM may occupy every channel slot in the default stack.
    let capacity = bt_classic_core::DefaultHost::L2CAP_CHANNEL_CAPACITY;
    let mut channels = Vec::new();
    for _ in 0..capacity {
        channels.push(open_channel(&mut pair, basic(672)));
    }
    assert_eq!(pair.a.l2cap_channels().count(), capacity);
    assert_eq!(pair.b.l2cap_channels().count(), capacity);

    // A local connect fails without changing existing channels.
    assert_eq!(
        pair.a.l2cap_connect(
            pair.now,
            pair.handle,
            bt_classic_core::Psm::new(PSM).unwrap()
        ),
        Err(bt_core::Error::NoResources)
    );
    assert_eq!(pair.a.l2cap_channels().count(), capacity);
    for (cid_a, _) in &channels {
        assert!(pair.a.l2cap_channel(*cid_a).is_some());
    }

    // A remote Connection Request for one more channel is answered with
    // "No Resources Available" rather than being ignored.
    pair.a
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::manual(672),
        )
        .unwrap();
    let request = [PSM.to_le_bytes()[0], PSM.to_le_bytes()[1], 0x00, 0x01];
    let mut command = vec![0x02u8, 0x7f]; // Connection Request, identifier 127
    command.extend_from_slice(&(request.len() as u16).to_le_bytes());
    command.extend_from_slice(&request);

    let mut pdu = Vec::new();
    pdu.extend_from_slice(&(command.len() as u16).to_le_bytes());
    pdu.extend_from_slice(&0x0001u16.to_le_bytes());
    pdu.extend_from_slice(&command);
    pair.a
        .handle_acl_data(pair.now, pair.handle, PbFlag::Complete, &pdu)
        .unwrap();

    let response = pair
        .poll_pdu(true)
        .expect("no Connection Response was sent");
    let response = response.2;
    // L2CAP header (4) + command code, identifier, length (4).
    assert_eq!(response[4], 0x03, "expected a Connection Response");
    assert_eq!(response[5], 0x7f, "the identifier was not echoed");
    let result = u16::from_le_bytes([response[12], response[13]]);
    assert_eq!(result, 0x0004, "expected No Resources Available");
}
