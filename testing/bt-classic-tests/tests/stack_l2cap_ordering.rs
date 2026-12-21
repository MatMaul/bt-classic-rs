//! L2CAP negotiation under adversarial packet ordering.
//!
//! L2CAP only guarantees per-direction ordering on the signaling channel. Both
//! peers may therefore emit Connection, Configure, and Disconnection requests at
//! the same time, and the two directions race. These tests drive the public
//! stack API through a deterministic scheduler that batches each side's output
//! and then delivers the queued signaling PDUs in pseudo-random order, plus
//! targeted reproductions for ordering bugs captured from real peers.

mod support;

use std::collections::VecDeque;

use bt_classic_core::{
    ChannelId, ChannelState, DefaultHost, ErtmParams, Event, L2capChannelParams, L2capMode,
    PsmPolicy, SegmentedParams,
};
use bt_core::{ConnHandle, Instant, PbFlag};
use support::{
    fake_controller::FakeController,
    stack::{PEER_A, Pair, establish_link, initialized, l2cap_pdu, poll_pdu, signal_command},
};

const PSM: u16 = 0x1001;
const SIGNALING_CID: u16 = 0x0001;

type Packet = (ConnHandle, PbFlag, Vec<u8>);

/// A small deterministic xorshift generator, so a failing seed is reproducible
/// without a test-only dependency.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_add(0x9e37_79b9_7f4a_7c15))
    }

    fn next(&mut self) -> u64 {
        let mut value = self.0;
        value ^= value << 13;
        value ^= value >> 7;
        value ^= value << 17;
        self.0 = value;
        value
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

/// Batches each direction's outgoing PDUs and delivers them in a seeded order.
///
/// Collecting a whole batch before delivering anything models a controller that
/// reports several fragments at once: a peer may answer a request and send its
/// own request before the first one reaches the other host.
#[derive(Default)]
struct Wire {
    to_b: VecDeque<Packet>,
    to_a: VecDeque<Packet>,
}

impl Wire {
    fn collect(&mut self, pair: &mut Pair) {
        while let Some(packet) = pair.poll_pdu(true) {
            self.to_b.push_back(packet);
        }
        while let Some(packet) = pair.poll_pdu(false) {
            self.to_a.push_back(packet);
        }
    }

    fn deliver_one(&mut self, pair: &mut Pair, rng: &mut Rng) -> bool {
        let from_a = match (self.to_a.is_empty(), self.to_b.is_empty()) {
            (true, true) => return false,
            // `to_a` holds packets sent by B, `to_b` holds packets sent by A.
            (false, true) => false,
            (true, false) => true,
            (false, false) => rng.below(2) == 0,
        };
        let packet = if from_a {
            self.to_b.pop_front()
        } else {
            self.to_a.pop_front()
        }
        .expect("selected direction has a packet");
        pair.deliver(from_a, packet);
        true
    }

    /// Runs the scheduler until both directions are idle.
    fn settle(&mut self, pair: &mut Pair, rng: &mut Rng, seed: u64) {
        for step in 0..20_000 {
            self.collect(pair);
            if !self.deliver_one(pair, rng) {
                return;
            }
            assert!(step < 19_999, "negotiation did not settle for seed {seed}");
        }
    }
}

fn segmented_params(mps: u16, fcs: bool) -> SegmentedParams {
    SegmentedParams { mps, fcs }
}

fn ertm_params(tx_window: u8) -> ErtmParams {
    ErtmParams {
        tx_window,
        max_transmit: 3,
        retransmission_timeout: 200,
        monitor_timeout: 12_000,
    }
}

fn drain(stack: &mut DefaultHost) -> Vec<EventSnapshot> {
    let mut events = Vec::new();
    while let Some(event) = stack.poll_event() {
        events.push(match event {
            Event::L2capData { cid, data, .. } => EventSnapshot::Data {
                cid,
                data: data.to_vec(),
            },
            Event::L2capChannelOpened { cid, .. } => EventSnapshot::Opened { cid },
            Event::L2capChannelClosed { cid, .. } => EventSnapshot::Closed { cid },
            _ => EventSnapshot::Other,
        });
    }
    events
}

#[derive(Debug, PartialEq, Eq)]
enum EventSnapshot {
    Data { cid: ChannelId, data: Vec<u8> },
    Opened { cid: ChannelId },
    Closed { cid: ChannelId },
    Other,
}

/// Exchanges an SDU after both channels are open, using the same reordering
/// scheduler so data and acknowledgements can cross in flight.
struct Transfer<'a> {
    from_a: bool,
    send_cid: ChannelId,
    expect_cid: ChannelId,
    payload: &'a [u8],
}

fn exchange(pair: &mut Pair, wire: &mut Wire, rng: &mut Rng, seed: u64, transfer: Transfer<'_>) {
    let Transfer {
        from_a,
        send_cid,
        expect_cid,
        payload,
    } = transfer;
    let sender = if from_a { &mut pair.a } else { &mut pair.b };
    sender.l2cap_send(send_cid, payload).unwrap();
    wire.settle(pair, rng, seed);

    let receiver = if from_a { &mut pair.b } else { &mut pair.a };
    let events = drain(receiver);
    assert!(
        events.iter().any(|event| matches!(
            event,
            EventSnapshot::Data { cid, data } if *cid == expect_cid && data == payload
        )),
        "SDU was not delivered for seed {seed}: {events:?}"
    );
    let sender = if from_a { &mut pair.a } else { &mut pair.b };
    drain(sender);
}

/// Runs one outbound channel through a reordering scheduler and returns the
/// negotiated channel on both sides.
fn negotiate(
    seed: u64,
    acl_mtu: u16,
    a_params: L2capChannelParams,
    b_policy: PsmPolicy,
) -> (Pair, ChannelId, ChannelId) {
    let mut pair = Pair::new(acl_mtu);
    pair.b
        .register_psm(bt_classic_core::Psm::new(PSM).unwrap(), b_policy)
        .unwrap();
    let cid_a = pair
        .a
        .l2cap_connect_with_params(
            pair.now,
            pair.handle,
            bt_classic_core::Psm::new(PSM).unwrap(),
            a_params,
        )
        .unwrap();

    let mut rng = Rng::new(seed);
    let mut wire = Wire::default();
    wire.settle(&mut pair, &mut rng, seed);

    let cid_b = pair
        .b
        .l2cap_channels()
        .find(|channel| channel.psm == PSM)
        .map(|channel| channel.local_cid)
        .expect("responder never created a channel");

    let a_info = pair
        .a
        .l2cap_channel(cid_a)
        .unwrap_or_else(|| panic!("initiator channel disappeared for seed {seed}"));
    let b_info = pair
        .b
        .l2cap_channel(cid_b)
        .expect("responder channel disappeared");
    assert_eq!(
        a_info.state,
        ChannelState::Open,
        "initiator did not open for seed {seed}"
    );
    assert_eq!(
        b_info.state,
        ChannelState::Open,
        "responder did not open for seed {seed}"
    );
    assert_eq!(
        a_info.mode, b_info.mode,
        "the two sides settled on different modes for seed {seed}"
    );

    (pair, cid_a, cid_b)
}

#[test]
fn randomized_initial_negotiation_converges() {
    // The matrix crosses the preferred mode of each side with an ERTM parameter
    // set that includes and omits the FCS option. `FCS` is negotiated
    // channel-wide, so both sides must still agree after the race.
    let cases: [(L2capChannelParams, PsmPolicy); 6] = [
        (L2capChannelParams::basic(672), PsmPolicy::accepting(672)),
        (
            L2capChannelParams::basic(672),
            PsmPolicy::accepting_ertm(672, segmented_params(672, true), ertm_params(4)),
        ),
        (
            L2capChannelParams::enhanced_retransmission(
                672,
                segmented_params(672, true),
                ertm_params(4),
            ),
            PsmPolicy::accepting(672),
        ),
        (
            L2capChannelParams::enhanced_retransmission(
                672,
                segmented_params(672, true),
                ertm_params(4),
            ),
            PsmPolicy::accepting_ertm(672, segmented_params(64, false), ertm_params(2)),
        ),
        (
            L2capChannelParams::basic(672).with_flush_timeout(0xffff),
            PsmPolicy::accepting_ertm(672, segmented_params(128, true), ertm_params(6)),
        ),
        (
            L2capChannelParams::enhanced_retransmission(
                672,
                segmented_params(900, false),
                ertm_params(8),
            ),
            PsmPolicy::accepting_ertm(672, segmented_params(48, true), ertm_params(3)),
        ),
    ];

    for (case, (a_params, b_policy)) in cases.into_iter().enumerate() {
        for seed in 0..64u64 {
            let seed = (case as u64) << 32 | seed;
            let acl_mtu = if seed.is_multiple_of(3) { 32 } else { 1024 };
            let (mut pair, cid_a, cid_b) = negotiate(seed, acl_mtu, a_params, b_policy);

            let mut rng = Rng::new(seed);
            let mut wire = Wire::default();
            exchange(
                &mut pair,
                &mut wire,
                &mut rng,
                seed,
                Transfer {
                    from_a: true,
                    send_cid: cid_a,
                    expect_cid: cid_b,
                    payload: b"initiator to responder",
                },
            );
            exchange(
                &mut pair,
                &mut wire,
                &mut rng,
                seed,
                Transfer {
                    from_a: false,
                    send_cid: cid_b,
                    expect_cid: cid_a,
                    payload: b"responder to initiator",
                },
            );
        }
    }
}

#[test]
fn simultaneous_connect_requests_keep_their_channels_separate() {
    // Both hosts open a channel to the same PSM before either sees the other's
    // Connection Request. L2CAP has no collision resolution: each stack ends up
    // with one outbound and one inbound channel. Each local CID must still map
    // to the peer channel it negotiated with, including when the two outbound
    // requests prefer different modes.
    let cases = [
        (
            L2capChannelParams::basic(672),
            PsmPolicy::accepting(672),
            L2capChannelParams::basic(672),
            PsmPolicy::accepting(672),
        ),
        (
            L2capChannelParams::enhanced_retransmission(
                672,
                segmented_params(96, true),
                ertm_params(4),
            ),
            PsmPolicy::accepting(672),
            L2capChannelParams::basic(672),
            PsmPolicy::accepting(672),
        ),
        (
            L2capChannelParams::basic(672),
            PsmPolicy::accepting_ertm(672, segmented_params(96, false), ertm_params(4)),
            L2capChannelParams::basic(672),
            PsmPolicy::accepting_ertm(672, segmented_params(64, true), ertm_params(3)),
        ),
        (
            L2capChannelParams::enhanced_retransmission(
                672,
                segmented_params(64, true),
                ertm_params(2),
            ),
            PsmPolicy::accepting_ertm(672, segmented_params(128, true), ertm_params(5)),
            L2capChannelParams::enhanced_retransmission(
                672,
                segmented_params(200, false),
                ertm_params(6),
            ),
            PsmPolicy::accepting_ertm(672, segmented_params(48, true), ertm_params(3)),
        ),
    ];

    for (case, (a_params, a_policy, b_params, b_policy)) in cases.into_iter().enumerate() {
        for inner in 0..32u64 {
            let seed = (case as u64) << 32 | inner;
            let mut pair = Pair::new(if seed.is_multiple_of(2) { 64 } else { 1024 });
            pair.a
                .register_psm(bt_classic_core::Psm::new(PSM).unwrap(), a_policy)
                .unwrap();
            pair.b
                .register_psm(bt_classic_core::Psm::new(PSM).unwrap(), b_policy)
                .unwrap();
            let a_out = pair
                .a
                .l2cap_connect_with_params(
                    pair.now,
                    pair.handle,
                    bt_classic_core::Psm::new(PSM).unwrap(),
                    a_params,
                )
                .unwrap();
            let b_out = pair
                .b
                .l2cap_connect_with_params(
                    pair.now,
                    pair.handle,
                    bt_classic_core::Psm::new(PSM).unwrap(),
                    b_params,
                )
                .unwrap();

            let mut rng = Rng::new(seed);
            let mut wire = Wire::default();
            wire.settle(&mut pair, &mut rng, seed);

            let a_channels: Vec<_> = pair
                .a
                .l2cap_channels()
                .filter(|channel| channel.psm == PSM)
                .collect();
            let b_channels: Vec<_> = pair
                .b
                .l2cap_channels()
                .filter(|channel| channel.psm == PSM)
                .collect();
            assert_eq!(a_channels.len(), 2, "seed {seed}: {a_channels:?}");
            assert_eq!(b_channels.len(), 2, "seed {seed}: {b_channels:?}");
            assert!(a_channels.iter().all(|c| c.state == ChannelState::Open));
            assert!(b_channels.iter().all(|c| c.state == ChannelState::Open));
            assert!(a_channels.iter().any(|channel| channel.local_cid == a_out));
            assert!(b_channels.iter().any(|channel| channel.local_cid == b_out));

            // Every local CID in one direction has exactly one counterpart,
            // and both ends of each mapped pair agree on the mode.
            for local in &a_channels {
                let peers: Vec<_> = b_channels
                    .iter()
                    .filter(|peer| peer.remote_cid == Some(local.local_cid.raw()))
                    .collect();
                assert_eq!(
                    peers.len(),
                    1,
                    "seed {seed}: A CID {:?} does not map to one B channel",
                    local.local_cid
                );
                assert_eq!(
                    peers[0].mode, local.mode,
                    "seed {seed}: mapped channels negotiated different modes"
                );
            }
        }
    }
}

#[test]
fn simultaneous_disconnect_requests_close_cleanly() {
    // Both applications close the same channel before either Disconnection
    // Request arrives. Each side answers the peer's request and its own
    // response then arrives for a channel that is already gone; that must not
    // leave a channel or an event behind.
    for seed in 0..64u64 {
        let (mut pair, cid_a, cid_b) = negotiate(
            seed,
            1024,
            L2capChannelParams::basic(672),
            PsmPolicy::accepting(672),
        );

        pair.a.l2cap_disconnect(cid_a).unwrap();
        pair.b.l2cap_disconnect(cid_b).unwrap();

        let mut rng = Rng::new(seed);
        let mut wire = Wire::default();
        wire.settle(&mut pair, &mut rng, seed);

        assert!(
            pair.a.l2cap_channel(cid_a).is_none(),
            "seed {seed}: A kept a closed channel"
        );
        assert!(
            pair.b.l2cap_channel(cid_b).is_none(),
            "seed {seed}: B kept a closed channel"
        );
        assert_eq!(pair.a.l2cap_channels().count(), 0);
        assert_eq!(pair.b.l2cap_channels().count(), 0);
    }
}

// ---------------------------------------------------------------------------
// Targeted ordering regressions
// ---------------------------------------------------------------------------

fn setup_stack(now: Instant) -> (DefaultHost, FakeController, ConnHandle) {
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(1).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    while stack.poll_event().is_some() {}
    (stack, controller, handle)
}

fn feed_connection_request(
    stack: &mut DefaultHost,
    now: Instant,
    handle: ConnHandle,
    identifier: u8,
    source_cid: u16,
) {
    let mut data = Vec::new();
    data.extend_from_slice(&PSM.to_le_bytes());
    data.extend_from_slice(&source_cid.to_le_bytes());
    let packet = l2cap_pdu(SIGNALING_CID, &signal_command(0x02, identifier, &data));
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &packet)
        .unwrap();
}

fn feed_connection_response(
    stack: &mut DefaultHost,
    now: Instant,
    handle: ConnHandle,
    identifier: u8,
    local_cid: ChannelId,
    remote_cid: u16,
) {
    let mut data = Vec::new();
    data.extend_from_slice(&remote_cid.to_le_bytes());
    data.extend_from_slice(&local_cid.raw().to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    let packet = l2cap_pdu(SIGNALING_CID, &signal_command(0x03, identifier, &data));
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &packet)
        .unwrap();
}

fn feed_basic_configure_request(
    stack: &mut DefaultHost,
    now: Instant,
    handle: ConnHandle,
    local_cid: ChannelId,
    identifier: u8,
) {
    let mut data = Vec::new();
    data.extend_from_slice(&local_cid.raw().to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&[0x01, 0x02, 0xa0, 0x02]); // MTU 672
    let packet = l2cap_pdu(SIGNALING_CID, &signal_command(0x04, identifier, &data));
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &packet)
        .unwrap();
}

fn feed_ertm_configure_request(
    stack: &mut DefaultHost,
    now: Instant,
    handle: ConnHandle,
    local_cid: ChannelId,
    identifier: u8,
) {
    let mut data = Vec::new();
    data.extend_from_slice(&local_cid.raw().to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&[0x01, 0x02, 0xa0, 0x02]); // MTU 672
    data.extend_from_slice(&[
        0x04, 0x09, 0x03, 0x05, 0x0a, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x03,
    ]); // ERTM: window 5, max transmit 10, default timeouts, MPS 960
    data.extend_from_slice(&[0x05, 0x01, 0x01]); // 16-bit FCS
    let packet = l2cap_pdu(SIGNALING_CID, &signal_command(0x04, identifier, &data));
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &packet)
        .unwrap();
}

fn accept_our_configure(
    stack: &mut DefaultHost,
    now: Instant,
    handle: ConnHandle,
    local_cid: ChannelId,
    identifier: u8,
) {
    let mut data = Vec::new();
    data.extend_from_slice(&local_cid.raw().to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    let packet = l2cap_pdu(SIGNALING_CID, &signal_command(0x05, identifier, &data));
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &packet)
        .unwrap();
}

fn channel_id_from_connection_response(pdu: &[u8]) -> ChannelId {
    assert_eq!(pdu[4], 0x03, "expected a Connection Response");
    ChannelId::new(u16::from_le_bytes([pdu[8], pdu[9]])).expect("dynamic local CID")
}

#[test]
fn extended_flow_specification_is_rejected_and_the_channel_can_retry() {
    // This stack does not advertise the Extended Flow Specification feature bit
    // (§4.12) and does not implement the Lockstep process (§7.1). A peer that
    // sends EFS is answered with Unacceptable Parameters and a local-mode
    // proposal, never an immediate Success; §5.6 also forbids combining EFS
    // with the Flush Timeout and QoS options.
    let now = Instant::from_micros(0);
    let (mut stack, controller, handle) = setup_stack(now);
    stack
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::accepting(672),
        )
        .unwrap();

    feed_connection_request(&mut stack, now, handle, 1, 0x0042);
    let response = poll_pdu(&mut stack, &controller, now);
    let cid = channel_id_from_connection_response(&response);
    let configure = poll_pdu(&mut stack, &controller, now);

    let mut data = Vec::new();
    data.extend_from_slice(&cid.raw().to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&[0x06, 0x10]);
    data.extend_from_slice(&[0; 16]);
    let request = l2cap_pdu(SIGNALING_CID, &signal_command(0x04, 5, &data));
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &request)
        .unwrap();

    let rejected = poll_pdu(&mut stack, &controller, now);
    assert_eq!(rejected[4], 0x05);
    assert_eq!(rejected[5], 5);
    assert_eq!(
        &rejected[12..14],
        &[0x01, 0x00],
        "result Unacceptable Parameters"
    );
    // The response proposes the local Basic mode and never echoes EFS (0x06).
    assert_eq!(
        &rejected[14..],
        &[
            0x04, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
        ]
    );
    assert_eq!(
        stack.l2cap_channel(cid).unwrap().state,
        ChannelState::Config,
        "the channel stays configurable for a retry"
    );

    // Retrying without EFS succeeds.
    feed_basic_configure_request(&mut stack, now, handle, cid, 6);
    let accepted = poll_pdu(&mut stack, &controller, now);
    assert_eq!(accepted[5], 6);
    assert_eq!(&accepted[12..14], &[0x00, 0x00], "result Success");
    accept_our_configure(&mut stack, now, handle, cid, configure[5]);

    let info = stack.l2cap_channel(cid).expect("channel vanished");
    assert_eq!(info.state, ChannelState::Open);
    assert_eq!(info.remote_mtu, Some(672));
}

#[test]
fn retransmitted_configure_request_is_answered_again() {
    // A lost response makes the peer resend the same Configure Request with the
    // same identifier. Answering it again keeps the handshake alive; treating
    // the duplicate as a protocol error would close a healthy channel.
    let now = Instant::from_micros(0);
    let (mut stack, controller, handle) = setup_stack(now);
    stack
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::accepting(672),
        )
        .unwrap();

    feed_connection_request(&mut stack, now, handle, 1, 0x0042);
    let response = poll_pdu(&mut stack, &controller, now);
    let cid = channel_id_from_connection_response(&response);
    let configure = poll_pdu(&mut stack, &controller, now);

    let mut data = Vec::new();
    data.extend_from_slice(&cid.raw().to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&[0x01, 0x02, 0xa0, 0x02]);
    let request = l2cap_pdu(SIGNALING_CID, &signal_command(0x04, 13, &data));

    for attempt in 0..2 {
        stack
            .handle_acl_data(now, handle, PbFlag::Complete, &request)
            .unwrap();
        let accepted = poll_pdu(&mut stack, &controller, now);
        assert_eq!(accepted[4], 0x05, "attempt {attempt}");
        assert_eq!(accepted[5], 13, "the duplicate keeps its identifier");
        assert_eq!(&accepted[12..14], &[0x00, 0x00]);
    }

    accept_our_configure(&mut stack, now, handle, cid, configure[5]);
    let info = stack.l2cap_channel(cid).expect("channel vanished");
    assert_eq!(info.state, ChannelState::Open);
}

#[test]
fn mode_switch_answers_immediately_and_waits_for_a_sibling_to_reissue() {
    // A responds to a second inbound channel while the first channel's
    // Configure Request still owns the connection's single outstanding
    // signaling transaction. The second channel prefers Streaming and the peer
    // asks for ERTM, which has higher §5.4 precedence, so the Configure
    // Response is sent immediately (§7.1 forbids blocking it) and the
    // replacement Configure Request is reissued when the sibling transaction
    // completes.
    let now = Instant::from_micros(0);
    let (mut stack, controller, handle) = setup_stack(now);
    stack
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::accepting(672).with_streaming(SegmentedParams::new()),
        )
        .unwrap();

    // Channel 1: outbound, Basic. Stop after our Configure Request.
    let cid1 = stack
        .l2cap_connect_with_params(
            now,
            handle,
            bt_classic_core::Psm::new(PSM).unwrap(),
            L2capChannelParams::basic(672),
        )
        .unwrap();
    let connect = poll_pdu(&mut stack, &controller, now);
    assert_eq!(connect[4], 0x02);
    feed_connection_response(&mut stack, now, handle, connect[5], cid1, 0x0042);
    let configure1 = poll_pdu(&mut stack, &controller, now);
    assert_eq!(configure1[4], 0x04);
    let configure1_id = configure1[5];

    // The peer sends its own Configure Request for channel 1. Answering it
    // completes that direction, but channel 1 cannot open until the peer
    // answers ours.
    feed_basic_configure_request(&mut stack, now, handle, cid1, 8);
    let accepted1 = poll_pdu(&mut stack, &controller, now);
    assert_eq!(accepted1[4], 0x05);
    assert_eq!(accepted1[5], 8);

    // Channel 2: inbound, accepted while channel 1 still configures.
    feed_connection_request(&mut stack, now, handle, 7, 0x0043);
    let response2 = poll_pdu(&mut stack, &controller, now);
    let cid2 = channel_id_from_connection_response(&response2);
    assert_eq!(&response2[10..12], &0x0043u16.to_le_bytes());
    let mut buffer = [0u8; 1024];
    assert!(
        stack.poll_acl(&mut buffer).is_none(),
        "the second Configure Request cannot start while the first is outstanding"
    );

    // The peer asks for ERTM on channel 2. The response is not blocked by the
    // sibling transaction.
    feed_ertm_configure_request(&mut stack, now, handle, cid2, 9);
    let accepted = poll_pdu(&mut stack, &controller, now);
    assert_eq!(
        accepted[4], 0x05,
        "expected an immediate Configure Response"
    );
    assert_eq!(accepted[5], 9, "the response keeps its identifier");
    assert_eq!(&accepted[12..14], &[0x00, 0x00], "result Success");
    assert!(
        stack.poll_acl(&mut buffer).is_none(),
        "the replacement request must wait for the sibling transaction"
    );
    let channel2 = stack.l2cap_channel(cid2).expect("second channel vanished");
    assert_eq!(channel2.mode, L2capMode::EnhancedRetransmission);

    // Completing channel 1's configuration releases the signaling channel.
    accept_our_configure(&mut stack, now, handle, cid1, configure1_id);

    let replacement = poll_pdu(&mut stack, &controller, now);
    assert_eq!(
        replacement[4], 0x04,
        "the replacement Configure Request is sent when the channel frees"
    );
    assert_eq!(&replacement[8..10], &0x0043u16.to_le_bytes());
    assert_eq!(replacement[16], 0x04, "expected the ERTM RFC option");

    accept_our_configure(&mut stack, now, handle, cid2, replacement[5]);

    assert_eq!(
        stack.l2cap_channel(cid1).map(|channel| channel.state),
        Some(ChannelState::Open)
    );
    let channel2 = stack.l2cap_channel(cid2).expect("second channel vanished");
    assert_eq!(channel2.state, ChannelState::Open);
    assert_eq!(channel2.mode, L2capMode::EnhancedRetransmission);
}

#[test]
fn unknown_configuration_options_leave_the_channel_configurable() {
    // The specification lets a requester retry after an "Unknown Options"
    // response. Tearing the channel down instead makes a peer that sends an
    // option we do not implement lose the channel outright.
    let now = Instant::from_micros(0);
    let (mut stack, controller, handle) = setup_stack(now);
    stack
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::accepting(672),
        )
        .unwrap();

    feed_connection_request(&mut stack, now, handle, 1, 0x0042);
    let response = poll_pdu(&mut stack, &controller, now);
    let cid = channel_id_from_connection_response(&response);
    let configure = poll_pdu(&mut stack, &controller, now);
    assert_eq!(configure[4], 0x04);

    // MTU plus an option type this stack does not know.
    let mut data = Vec::new();
    data.extend_from_slice(&cid.raw().to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&[0x01, 0x02, 0xa0, 0x02]);
    data.extend_from_slice(&[0x3f, 0x02, 0xaa, 0xbb]);
    let request = l2cap_pdu(SIGNALING_CID, &signal_command(0x04, 11, &data));
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &request)
        .unwrap();

    let rejected = poll_pdu(&mut stack, &controller, now);
    assert_eq!(rejected[4], 0x05);
    assert_eq!(
        &rejected[12..14],
        &0x0003u16.to_le_bytes(),
        "expected an Unknown Options result"
    );
    assert!(
        stack.l2cap_channel(cid).is_some(),
        "the channel must stay in the configuration state"
    );
    assert!(
        !drain(&mut stack)
            .iter()
            .any(|event| matches!(event, EventSnapshot::Closed { .. })),
        "the channel was closed after Unknown Options"
    );

    // The peer retries without the unknown option, and the channel opens.
    let mut data = Vec::new();
    data.extend_from_slice(&cid.raw().to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&[0x01, 0x02, 0xa0, 0x02]);
    let request = l2cap_pdu(SIGNALING_CID, &signal_command(0x04, 12, &data));
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &request)
        .unwrap();
    let accepted = poll_pdu(&mut stack, &controller, now);
    assert_eq!(accepted[4], 0x05);
    assert_eq!(&accepted[12..14], &[0x00, 0x00]);
    accept_our_configure(&mut stack, now, handle, cid, configure[5]);

    let info = stack.l2cap_channel(cid).expect("channel vanished");
    assert_eq!(info.state, ChannelState::Open);
    assert_eq!(info.mode, L2capMode::Basic);
    assert_eq!(
        info.remote_mtu,
        Some(672),
        "the retried MTU must be recorded"
    );
}
