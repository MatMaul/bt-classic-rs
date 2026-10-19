//! M7.4 multi-channel L2CAP plumbing through the public stack API.
//!
//! The tests drive two sans-IO stacks over a simulated ACL link and exercise
//! several independent channels to the same PSM on one connection: mixed
//! Basic/ERTM modes, interleaved data, independent ERTM windows and timers,
//! per-channel teardown, link loss, and channel-table exhaustion.

mod support;

use bt_classic_core::{
    BdAddr, ChannelId, ChannelState, ConnHandle, DefaultStack, Duration, ErtmParams, Event,
    Instant, L2capChannelParams, L2capMode, L2capModeMask, PbFlag, PsmPolicy, StackConfig, Status,
    hci::codes::op,
};
use support::fake_controller::FakeController;

const PEER_A: BdAddr = BdAddr::new([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
const PEER_B: BdAddr = BdAddr::new([0x66, 0x55, 0x44, 0x33, 0x22, 0x11]);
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

fn drain(stack: &mut DefaultStack) -> Vec<TestEvent> {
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

fn ertm_params(tx_window: u8, retransmission_timeout: u16) -> ErtmParams {
    ErtmParams {
        tx_window,
        max_transmit: 3,
        retransmission_timeout,
        monitor_timeout: 12_000,
        mps: 64,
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

    // The responder accepts each channel explicitly so a test can pick Basic
    // or ERTM per channel even though all channels share the PSM.
    b.register_psm(
        PSM,
        PsmPolicy::manual(672).with_accept_modes(L2capModeMask::ALL),
    )
    .unwrap();

    Pair {
        a,
        ca,
        b,
        cb,
        handle,
        now,
    }
}

/// Opens one outbound channel to [`PSM`] and accepts it with `params`.
fn open_channel(pair: &mut Pair, params: L2capChannelParams) -> (ChannelId, ChannelId) {
    let cid_a = pair
        .a
        .l2cap_connect_with_params(pair.now, pair.handle, PSM, params)
        .unwrap();
    pump(pair);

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
    pump(pair);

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
    pump(pair);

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

/// Polls one complete ACL PDU from one stack and releases the controller credit.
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

fn deliver(pair: &mut Pair, from_a: bool, packet: (ConnHandle, PbFlag, Vec<u8>)) {
    let (handle, pb, data) = packet;
    if from_a {
        pair.b.handle_acl_data(pair.now, handle, pb, &data).unwrap();
    } else {
        pair.a.handle_acl_data(pair.now, handle, pb, &data).unwrap();
    }
}

fn basic(mtu: u16) -> L2capChannelParams {
    L2capChannelParams::basic(mtu)
}

fn ertm(mtu: u16, params: ErtmParams) -> L2capChannelParams {
    L2capChannelParams::enhanced_retransmission(mtu, params)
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
    pump(&mut pair);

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
    let first = poll_pdu(&mut pair, true).expect("the first channel did not send");
    let second = poll_pdu(&mut pair, true).expect("the second channel was blocked by its sibling");
    assert!(first.2.len() <= 1024 && second.2.len() <= 1024);

    let info1 = pair.a.l2cap_channel(cid_a1).unwrap();
    assert!(info1.ertm_stalled, "the one-frame window was not stalled");
    assert_eq!(
        info1.ertm_counters.map(|counters| counters.window_stalls),
        Some(1)
    );
    assert_eq!(
        pair.a
            .l2cap_channel(cid_a2)
            .unwrap()
            .ertm_counters
            .map(|counters| counters.window_stalls),
        Some(0)
    );

    // Releasing the first frame unblocks the first channel while the second
    // keeps its own state.
    deliver(&mut pair, true, first);
    deliver(&mut pair, true, second);
    pump(&mut pair);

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

    // The first channel retransmits after 200 ms, the second after 500 ms.
    let (cid_a1, cid_b1) = open_channel(&mut pair, ertm(672, ertm_params(2, 200)));
    let (cid_a2, cid_b2) = open_channel(&mut pair, ertm(672, ertm_params(2, 500)));

    let sdu1 = [0x33u8; 32];
    let sdu2 = [0x44u8; 32];
    pair.a.l2cap_send(cid_a1, &sdu1).unwrap();
    pair.a.l2cap_send(cid_a2, &sdu2).unwrap();

    // Drop the initial frames to force both channels into retransmission.
    let _ = poll_pdu(&mut pair, true).expect("first channel did not send");
    let _ = poll_pdu(&mut pair, true).expect("second channel did not send");

    // 250 ms: only the first channel's retransmission timer has expired.
    pair.now = pair.now.wrapping_add(Duration::from_millis(250));
    pair.a.handle_timeout(pair.now);
    let retransmission = poll_pdu(&mut pair, true).expect("the first channel did not retransmit");
    deliver(&mut pair, true, retransmission);
    pump(&mut pair);

    assert_eq!(
        pair.a
            .l2cap_ertm_counters(cid_a1)
            .map(|counters| counters.retransmissions),
        Some(1)
    );
    assert_eq!(
        pair.a
            .l2cap_ertm_counters(cid_a2)
            .map(|counters| counters.retransmissions),
        Some(0)
    );
    assert!(
        drain(&mut pair.b)
            .into_iter()
            .any(|event| matches!(event, TestEvent::Data { cid, data } if cid == cid_b1 && data.as_slice() == sdu1))
    );
    drain(&mut pair.a);

    // 550 ms: the second channel's timer expires independently.
    pair.now = pair.now.wrapping_add(Duration::from_millis(300));
    pair.a.handle_timeout(pair.now);
    let retransmission = poll_pdu(&mut pair, true).expect("the second channel did not retransmit");
    deliver(&mut pair, true, retransmission);
    pump(&mut pair);

    assert_eq!(
        pair.a
            .l2cap_ertm_counters(cid_a1)
            .map(|counters| counters.retransmissions),
        Some(1),
        "the first channel retransmitted again without a new timeout"
    );
    assert_eq!(
        pair.a
            .l2cap_ertm_counters(cid_a2)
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
    pump(&mut pair);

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
        .l2cap_connect_with_params(pair.now, pair.handle, PSM, basic(672))
        .unwrap();
    pump(&mut pair);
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
    let response = poll_pdu(&mut pair, false).expect("no Connection Response");
    deliver(&mut pair, false, response);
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

    pump(&mut pair);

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
    // channel.
    let rejected = pair
        .a
        .l2cap_connect_with_params(pair.now, pair.handle, 0x0fff, basic(672))
        .unwrap();
    pump(&mut pair);
    assert!(pair.a.l2cap_channel(rejected).is_none());
    drain(&mut pair.a);
    drain(&mut pair.b);

    let (cid_a, cid_b) = open_channel(&mut pair, basic(672));
    assert_ne!(cid_a, cid_b, "the test needs asymmetric CIDs");

    pair.a.l2cap_disconnect(cid_a).unwrap();
    pump(&mut pair);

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

    let response = poll_pdu(&mut pair, true).expect("no Echo Response was sent");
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

    // The default stack has eight channel slots. One PSM may occupy all of
    // them.
    let mut channels = Vec::new();
    for _ in 0..8 {
        channels.push(open_channel(&mut pair, basic(672)));
    }
    assert_eq!(pair.a.l2cap_channels().count(), 8);
    assert_eq!(pair.b.l2cap_channels().count(), 8);

    // A local connect fails without changing existing channels.
    assert_eq!(
        pair.a.l2cap_connect(pair.now, pair.handle, PSM),
        Err(bt_classic_core::Error::NoResources)
    );
    assert_eq!(pair.a.l2cap_channels().count(), 8);
    for (cid_a, _) in &channels {
        assert!(pair.a.l2cap_channel(*cid_a).is_some());
    }

    // A remote Connection Request for a ninth channel is answered with
    // "No Resources Available" rather than being ignored.
    pair.a.register_psm(PSM, PsmPolicy::manual(672)).unwrap();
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

    let response = poll_pdu(&mut pair, true).expect("no Connection Response was sent");
    let response = response.2;
    // L2CAP header (4) + command code, identifier, length (4).
    assert_eq!(response[4], 0x03, "expected a Connection Response");
    assert_eq!(response[5], 0x7f, "the identifier was not echoed");
    let result = u16::from_le_bytes([response[12], response[13]]);
    assert_eq!(result, 0x0004, "expected No Resources Available");
}
