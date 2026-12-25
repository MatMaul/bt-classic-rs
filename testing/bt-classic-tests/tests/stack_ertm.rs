//! ERTM mode negotiation through the public stack API.
//!
//! The tests drive two sans-IO stacks over a simulated ACL link. They cover
//! the Basic/ERTM negotiation matrix, manual mode selection, policy rejection,
//! malformed configuration options, and the Basic-mode regression path.

mod support;

use bt_classic_core::{
    ChannelId, ChannelState, DefaultHost, ErtmParams, Event, L2capChannelParams, L2capMode,
    L2capModeMask, PsmPolicy, SegmentedParams,
};
use bt_core::{ConnHandle, Error, Instant, PbFlag};
use support::{
    fake_controller::FakeController,
    stack::{
        PEER_A, Pair, answer_feature_query, answer_feature_query_with_mask, establish_link,
        initialized, l2cap_pdu, poll_pdu, signal_command,
    },
};

const PSM: u16 = 0x1001;
const SIGNALING_CID: u16 = 0x0001;

#[derive(Debug, PartialEq, Eq)]
enum TestEvent {
    Request { cid: ChannelId },
    Opened { cid: ChannelId },
    Data { cid: ChannelId, data: Vec<u8> },
    Closed { cid: ChannelId },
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
            Event::L2capChannelClosed { cid, .. } => TestEvent::Closed { cid },
            _ => TestEvent::Other,
        });
    }
    events
}

fn ertm_params(tx_window: u8) -> ErtmParams {
    ErtmParams {
        tx_window,
        max_transmit: 3,
        // Zero is the required ACL-U Configure Request value (§8.6.2.1).
        retransmission_timeout: 0,
        monitor_timeout: 0,
    }
}

fn ertm_channel(tx_window: u8) -> L2capChannelParams {
    L2capChannelParams::enhanced_retransmission(672, SegmentedParams::new(), ertm_params(tx_window))
}

/// Returns the offset of `option_type` in a Configure Request PDU's
/// configuration options.
fn configure_option_offset(pdu: &[u8], option_type: u8) -> Option<usize> {
    // L2CAP header (4) | Code (1) | Identifier (1) | Length (2) |
    // DCID (2) | Flags (2) | options.
    let mut index = 12;
    while index + 2 <= pdu.len() {
        let kind = pdu[index];
        let len = usize::from(pdu[index + 1]);
        if kind == option_type {
            return Some(index);
        }
        index += 2 + len;
    }
    None
}

/// Returns whether a Configure Request PDU carries `option_type` in its
/// configuration options.
fn configure_has_option(pdu: &[u8], option_type: u8) -> bool {
    configure_option_offset(pdu, option_type).is_some()
}

/// Establishes a channel and returns the local CIDs on both sides when the
/// channel remains open.
fn establish_pair(
    a_params: L2capChannelParams,
    b_policy: PsmPolicy,
    b_params: Option<L2capChannelParams>,
) -> (Pair, ChannelId, Option<ChannelId>) {
    let mut pair = Pair::new(1024);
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
    pair.pump();

    let cid_b = if b_policy.auto_accept {
        drain(&mut pair.b)
            .into_iter()
            .find_map(|event| match event {
                TestEvent::Opened { cid } => Some(cid),
                _ => None,
            })
    } else {
        let request = drain(&mut pair.b)
            .into_iter()
            .find_map(|event| match event {
                TestEvent::Request { cid } => Some(cid),
                _ => None,
            })
            .expect("application did not receive a channel request");
        match b_params {
            Some(params) => pair.b.l2cap_accept_with_params(request, params).unwrap(),
            None => pair.b.l2cap_accept(request).unwrap(),
        }
        pair.pump();
        Some(request)
    };

    (pair, cid_a, cid_b)
}

#[test]
fn basic_channels_stay_basic() {
    let (mut pair, cid_a, cid_b) = establish_pair(
        L2capChannelParams::basic(672),
        PsmPolicy::accepting(672),
        None,
    );
    let cid_b = cid_b.expect("responder did not open the channel");

    let a = pair.a.l2cap_channel(cid_a).unwrap();
    let b = pair.b.l2cap_channel(cid_b).unwrap();
    assert_eq!(a.state, ChannelState::Open);
    assert_eq!(a.mode, L2capMode::Basic);
    assert!(a.ertm.is_none());
    assert!(a.remote_ertm.is_none());
    assert_eq!(b.mode, L2capMode::Basic);

    // Basic-mode data transfer is unchanged.
    pair.a.l2cap_send(cid_a, &[0x11, 0x22, 0x33]).unwrap();
    pair.pump();
    let data = drain(&mut pair.b)
        .into_iter()
        .find_map(|event| match event {
            TestEvent::Data { cid, data } if cid == cid_b => Some(data),
            _ => None,
        })
        .expect("responder did not receive the SDU");
    assert_eq!(data, [0x11, 0x22, 0x33]);
}

#[test]
fn ertm_pair_negotiates_mode_and_parameters() {
    let a_params = ertm_channel(8);
    let b_params = ertm_channel(4);
    let (mut pair, cid_a, cid_b) = establish_pair(
        a_params,
        PsmPolicy::accepting_ertm(672, b_params.segmented, b_params.ertm),
        None,
    );
    let cid_b = cid_b.expect("responder did not open the channel");

    let a = pair.a.l2cap_channel(cid_a).unwrap();
    let b = pair.b.l2cap_channel(cid_b).unwrap();
    assert_eq!(a.state, ChannelState::Open);
    assert_eq!(a.mode, L2capMode::EnhancedRetransmission);
    assert_eq!(a.ertm, Some(a_params.ertm));
    assert_eq!(a.remote_ertm, Some(b_params.ertm));
    assert_eq!(b.state, ChannelState::Open);
    assert_eq!(b.mode, L2capMode::EnhancedRetransmission);
    assert_eq!(b.ertm, Some(b_params.ertm));
    assert_eq!(b.remote_ertm, Some(a_params.ertm));

    // ERTM transmits I-frames over the negotiated channel.
    pair.a.l2cap_send(cid_a, &[0x00, 0x01, 0x02]).unwrap();
    pair.pump();
    let data = drain(&mut pair.b)
        .into_iter()
        .find_map(|event| match event {
            TestEvent::Data { cid, data } if cid == cid_b => Some(data),
            _ => None,
        })
        .expect("responder did not receive the ERTM SDU");
    assert_eq!(data, [0x00, 0x01, 0x02]);
}

#[test]
fn manual_accept_selects_ertm() {
    // The default manual policy accepts both modes; no extra configuration is
    // needed to select ERTM on the accept path.
    let policy = PsmPolicy::manual(672);
    let params = ertm_channel(8);
    let (pair, cid_a, cid_b) = establish_pair(ertm_channel(8), policy, Some(params));
    let cid_b = cid_b.expect("responder did not open the channel");

    assert_eq!(
        pair.a.l2cap_channel(cid_a).unwrap().mode,
        L2capMode::EnhancedRetransmission
    );
    assert_eq!(
        pair.b.l2cap_channel(cid_b).unwrap().mode,
        L2capMode::EnhancedRetransmission
    );
}

#[test]
fn ertm_falls_back_to_basic_when_the_peer_is_basic_only() {
    let mut pair = Pair::new(1024);
    pair.b
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::accepting(672).with_accept_modes(L2capModeMask::BASIC),
        )
        .unwrap();
    let cid_a = pair
        .a
        .l2cap_connect_with_params(
            pair.now,
            pair.handle,
            bt_classic_core::Psm::new(PSM).unwrap(),
            ertm_channel(8),
        )
        .unwrap();
    pair.pump();

    let a = pair
        .a
        .l2cap_channel(cid_a)
        .expect("initiator closed the channel instead of falling back");
    assert_eq!(a.state, ChannelState::Open);
    assert_eq!(a.mode, L2capMode::Basic);
    let cid_b = pair
        .b
        .l2cap_channels()
        .next()
        .expect("responder closed the channel")
        .local_cid;
    assert_eq!(pair.b.l2cap_channel(cid_b).unwrap().mode, L2capMode::Basic);
}

#[test]
fn ertm_responder_follows_a_basic_only_peer() {
    // The responder prefers ERTM and accepts both modes, but the initiator
    // requires Basic (state 2). Basic has the highest precedence in state 1, so
    // the responder must accept the peer's Basic Configure Request and re-issue
    // its own request in Basic instead of answering with Unacceptable
    // Parameters. Both requests cross on the wire, so this also covers a
    // downgrade while the responder's ERTM request is still outstanding.
    let mut pair = Pair::new(1024);
    pair.b
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::accepting_ertm(672, SegmentedParams::new(), ertm_params(8)),
        )
        .unwrap();
    let cid_a = pair
        .a
        .l2cap_connect_with_params(
            pair.now,
            pair.handle,
            bt_classic_core::Psm::new(PSM).unwrap(),
            L2capChannelParams::basic(672).with_accept_modes(L2capModeMask::BASIC),
        )
        .unwrap();
    pair.pump();

    let a = pair
        .a
        .l2cap_channel(cid_a)
        .expect("initiator closed the channel instead of settling on Basic");
    assert_eq!(a.state, ChannelState::Open);
    assert_eq!(a.mode, L2capMode::Basic);
    let cid_b = pair
        .b
        .l2cap_channels()
        .next()
        .expect("responder closed the channel")
        .local_cid;
    let b = pair.b.l2cap_channel(cid_b).unwrap();
    assert_eq!(b.state, ChannelState::Open);
    assert_eq!(b.mode, L2capMode::Basic);
}

#[test]
fn ertm_retries_in_basic_after_a_rejection() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(8).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain(&mut stack);

    let cid = stack
        .l2cap_connect_with_params(
            now,
            handle,
            bt_classic_core::Psm::new(PSM).unwrap(),
            ertm_channel(8),
        )
        .unwrap();
    let request = poll_pdu(&mut stack, &controller, now);
    let mut data = Vec::new();
    data.extend_from_slice(&0x0042u16.to_le_bytes());
    data.extend_from_slice(&cid.raw().to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    let packet = l2cap_pdu(SIGNALING_CID, &signal_command(0x03, request[5], &data));
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &packet)
        .unwrap();

    // ERTM is only offered after the peer's Extended Feature Mask is known.
    let query = poll_pdu(&mut stack, &controller, now);
    answer_feature_query(&mut stack, now, handle, &query);

    // The first Configure Request asks for ERTM.
    let configure = poll_pdu(&mut stack, &controller, now);
    assert_eq!(configure[4], 0x04, "expected a Configure Request");
    let rfc = configure_option_offset(&configure, 0x04).expect("expected the RFC option");
    assert_eq!(
        configure[rfc + 2],
        L2capMode::EnhancedRetransmission.as_raw()
    );

    let mut response = Vec::new();
    response.extend_from_slice(&cid.raw().to_le_bytes());
    response.extend_from_slice(&0u16.to_le_bytes());
    response.extend_from_slice(&1u16.to_le_bytes()); // unacceptable
    let packet = l2cap_pdu(
        SIGNALING_CID,
        &signal_command(0x05, configure[5], &response),
    );
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &packet)
        .unwrap();

    // The rejected channel retries in Basic mode without the RFC option.
    let retry = poll_pdu(&mut stack, &controller, now);
    assert_eq!(retry[4], 0x04, "expected a replacement Configure Request");
    assert_eq!(
        &retry[12..],
        &[],
        "the all-default Basic retry carries no options"
    );
    assert_eq!(stack.l2cap_channel(cid).unwrap().mode, L2capMode::Basic);
}

#[test]
fn strict_ertm_is_rejected_by_a_basic_only_peer() {
    let mut pair = Pair::new(1024);
    pair.b
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::accepting(672).with_accept_modes(L2capModeMask::BASIC),
        )
        .unwrap();
    let cid_a = pair
        .a
        .l2cap_connect_with_params(
            pair.now,
            pair.handle,
            bt_classic_core::Psm::new(PSM).unwrap(),
            ertm_channel(8).with_accept_modes(L2capModeMask::ENHANCED_RETRANSMISSION),
        )
        .unwrap();
    pair.pump();

    assert!(
        pair.a.l2cap_channel(cid_a).is_none(),
        "initiator kept a channel after the mode mismatch"
    );
    assert_eq!(pair.b.l2cap_channels().count(), 0);
    assert!(
        drain(&mut pair.a)
            .iter()
            .any(|event| matches!(event, TestEvent::Closed { .. })),
        "initiator did not report closure"
    );
}

#[test]
fn basic_wins_while_the_responder_awaits_the_feature_mask() {
    // The responder prefers ERTM and the initiator asks for Basic. Before an
    // ERTM Configure Request may be sent, the responder queries the peer's
    // Extended Feature Mask (§5.4). The initiator's Basic request arrives while
    // that query is outstanding, and Basic has the highest state-1 precedence,
    // so the channel settles on Basic. The ERTM-follow path with a known mask
    // is covered by the configuration golden vectors.
    let mut pair = Pair::new(1024);
    pair.b
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::accepting_ertm(672, SegmentedParams::new(), ertm_params(8)),
        )
        .unwrap();
    let cid_a = pair
        .a
        .l2cap_connect_with_params(
            pair.now,
            pair.handle,
            bt_classic_core::Psm::new(PSM).unwrap(),
            L2capChannelParams::basic(672),
        )
        .unwrap();
    pair.pump();

    let a = pair
        .a
        .l2cap_channel(cid_a)
        .expect("initiator closed the channel instead of settling on Basic");
    assert_eq!(a.state, ChannelState::Open);
    assert_eq!(a.mode, L2capMode::Basic);
    let cid_b = pair
        .b
        .l2cap_channels()
        .next()
        .expect("responder closed the channel")
        .local_cid;
    assert_eq!(pair.b.l2cap_channel(cid_b).unwrap().mode, L2capMode::Basic);
}

#[test]
fn basic_channel_wins_while_the_responder_awaits_the_feature_mask() {
    // The exchange that a CSR-based AVRCP sink triggers: the initiator asks for
    // Basic, but the responder accepts the channel with ERTM parameters. The
    // responder still has to query the initiator's feature mask before it may
    // propose ERTM, so Basic (the higher state-1 precedence) settles first.
    let mut pair = Pair::new(1024);
    pair.b
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::manual(672),
        )
        .unwrap();
    let cid_a = pair
        .a
        .l2cap_connect_with_params(
            pair.now,
            pair.handle,
            bt_classic_core::Psm::new(PSM).unwrap(),
            L2capChannelParams::basic(672),
        )
        .unwrap();
    pair.pump();

    let request = drain(&mut pair.b)
        .into_iter()
        .find_map(|event| match event {
            TestEvent::Request { cid } => Some(cid),
            _ => None,
        })
        .expect("application did not receive a channel request");
    let cid_b = pair
        .b
        .l2cap_accept_with_params(request, ertm_channel(4))
        .map(|()| request)
        .expect("responder rejected the channel");
    pair.pump();

    let a = pair
        .a
        .l2cap_channel(cid_a)
        .expect("initiator closed the channel instead of settling on Basic");
    assert_eq!(a.state, ChannelState::Open);
    assert_eq!(a.mode, L2capMode::Basic);
    assert_eq!(pair.b.l2cap_channel(cid_b).unwrap().mode, L2capMode::Basic);

    // Basic-mode data flows in both directions after the negotiation.
    pair.a.l2cap_send(cid_a, &[0x33, 0x44]).unwrap();
    pair.pump();
    let data = drain(&mut pair.b)
        .into_iter()
        .find_map(|event| match event {
            TestEvent::Data { cid, data } if cid == cid_b => Some(data),
            _ => None,
        })
        .expect("responder did not receive the SDU");
    assert_eq!(data, [0x33, 0x44]);
}

#[test]
fn default_accept_checks_the_policy_mode_set() {
    let mut pair = Pair::new(1024);
    pair.b
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::manual(672).with_accept_modes(L2capModeMask::ENHANCED_RETRANSMISSION),
        )
        .unwrap();
    let cid_a = pair
        .a
        .l2cap_connect_with_params(
            pair.now,
            pair.handle,
            bt_classic_core::Psm::new(PSM).unwrap(),
            ertm_channel(8),
        )
        .unwrap();
    pair.pump();

    let request = drain(&mut pair.b)
        .into_iter()
        .find_map(|event| match event {
            TestEvent::Request { cid } => Some(cid),
            _ => None,
        })
        .expect("application did not receive a channel request");

    // The policy's default mode is Basic, which it does not accept.
    assert_eq!(pair.b.l2cap_accept(request), Err(Error::InvalidParameter));
    pair.b
        .l2cap_accept_with_params(request, ertm_channel(8))
        .unwrap();
    pair.pump();

    assert_eq!(
        pair.a.l2cap_channel(cid_a).unwrap().mode,
        L2capMode::EnhancedRetransmission
    );
}

#[test]
fn accept_parameters_must_be_allowed_by_the_policy() {
    let mut pair = Pair::new(1024);
    pair.b
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::manual(672).with_accept_modes(L2capModeMask::BASIC),
        )
        .unwrap();
    let cid_a = pair
        .a
        .l2cap_connect_with_params(
            pair.now,
            pair.handle,
            bt_classic_core::Psm::new(PSM).unwrap(),
            L2capChannelParams::basic(672),
        )
        .unwrap();
    pair.pump();

    let request = drain(&mut pair.b)
        .into_iter()
        .find_map(|event| match event {
            TestEvent::Request { cid } => Some(cid),
            _ => None,
        })
        .expect("application did not receive a channel request");

    assert_eq!(
        pair.b.l2cap_accept_with_params(request, ertm_channel(8)),
        Err(Error::InvalidParameter)
    );
    pair.b.l2cap_accept(request).unwrap();
    pair.pump();

    assert_eq!(pair.a.l2cap_channel(cid_a).unwrap().mode, L2capMode::Basic);
}

#[test]
fn policy_registration_validates_mode_and_parameters() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    assert_eq!(
        stack.register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::accepting(672)
                .with_mode(L2capMode::EnhancedRetransmission)
                .with_accept_modes(L2capModeMask::BASIC)
        ),
        Err(Error::InvalidParameter)
    );

    let mut invalid = ertm_params(8);
    invalid.tx_window = 0;
    assert_eq!(
        stack.register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::accepting_ertm(672, SegmentedParams::new(), invalid)
        ),
        Err(Error::InvalidParameter)
    );
}

#[test]
fn outbound_connect_validates_ertm_parameters() {
    let mut pair = Pair::new(1024);
    let mut invalid = ertm_params(8);
    invalid.tx_window = 0;
    assert_eq!(
        pair.a.l2cap_connect_with_params(
            pair.now,
            pair.handle,
            bt_classic_core::Psm::new(PSM).unwrap(),
            L2capChannelParams::enhanced_retransmission(672, SegmentedParams::new(), invalid,),
        ),
        Err(Error::InvalidParameter)
    );
}

/// Creates one initialized stack with an inbound channel in the configuration
/// state and returns the identifier of the stack's Configure Request.
fn setup_inbound_channel(
    stack: &mut DefaultHost,
    controller: &FakeController,
    now: Instant,
    handle: ConnHandle,
) -> u8 {
    stack
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::accepting(672),
        )
        .unwrap();
    let connect = l2cap_pdu(
        SIGNALING_CID,
        &signal_command(0x02, 1, &[0x01, 0x10, 0x42, 0x00]),
    );
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &connect)
        .unwrap();

    let response = poll_pdu(stack, controller, now);
    assert_eq!(response[4], 0x03, "expected a Connection Response");
    let configure = poll_pdu(stack, controller, now);
    assert_eq!(configure[4], 0x04, "expected a Configure Request");
    configure[5]
}

/// Creates one initialized stack with an inbound ERTM channel in the
/// configuration state and returns the identifier of the stack's Configure
/// Request.
fn setup_inbound_ertm_channel(
    stack: &mut DefaultHost,
    controller: &FakeController,
    now: Instant,
    handle: ConnHandle,
) -> u8 {
    stack
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::accepting_ertm(672, SegmentedParams::new(), ertm_params(8)),
        )
        .unwrap();
    let connect = l2cap_pdu(
        SIGNALING_CID,
        &signal_command(0x02, 1, &[0x01, 0x10, 0x42, 0x00]),
    );
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &connect)
        .unwrap();

    let response = poll_pdu(stack, controller, now);
    assert_eq!(response[4], 0x03, "expected a Connection Response");
    // ERTM is only offered after the peer's Extended Feature Mask is known.
    let query = poll_pdu(stack, controller, now);
    answer_feature_query(stack, now, handle, &query);
    let configure = poll_pdu(stack, controller, now);
    assert_eq!(configure[4], 0x04, "expected a Configure Request");
    configure[5]
}

#[test]
fn zeroed_ertm_timeouts_are_accepted() {
    // Captured from a Bose speaker: an ERTM Configure Request whose
    // retransmission and monitor timeouts are zero. Zero is in fact the
    // required ACL-U value (§8.6.2.1), so it must be accepted; the local
    // timers are derived independently.
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(1).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    setup_inbound_ertm_channel(&mut stack, &controller, now, handle);

    let request = l2cap_pdu(
        SIGNALING_CID,
        &signal_command(
            0x04,
            7,
            &[
                0x40, 0x00, 0x00, 0x00, // Destination CID and flags
                0x01, 0x02, 0xa0, 0x02, // MTU 672
                0x02, 0x02, 0xff, 0xff, // flush timeout
                0x04, 0x09, 0x03, 0x05, 0x0a, 0x00, 0x00, 0x00, 0x00, 0xc0,
                0x03, // ERTM: window 5, max transmit 10, zero timeouts, MPS 960
                0x05, 0x01, 0x01, // 16-bit FCS
            ],
        ),
    );
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &request)
        .unwrap();

    let response = poll_pdu(&mut stack, &controller, now);
    assert_eq!(response[4], 0x05, "expected a Configure Response");
    assert_eq!(&response[12..14], &[0x00, 0x00], "result Success");
    assert!(
        !drain(&mut stack)
            .iter()
            .any(|event| matches!(event, TestEvent::Closed { .. })),
        "the channel must stay configured"
    );
}

#[test]
fn a_peer_without_ertm_is_configured_in_basic() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(12).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain(&mut stack);

    stack
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::accepting_ertm(672, SegmentedParams::new(), ertm_params(8)),
        )
        .unwrap();
    let cid = stack
        .l2cap_connect(now, handle, bt_classic_core::Psm::new(PSM).unwrap())
        .unwrap();

    let connect = poll_pdu(&mut stack, &controller, now);
    let mut data = Vec::new();
    data.extend_from_slice(&0x0042u16.to_le_bytes());
    data.extend_from_slice(&cid.raw().to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    let packet = l2cap_pdu(SIGNALING_CID, &signal_command(0x03, connect[5], &data));
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &packet)
        .unwrap();

    let query = poll_pdu(&mut stack, &controller, now);
    answer_feature_query_with_mask(&mut stack, now, handle, &query, 0);

    let configure = poll_pdu(&mut stack, &controller, now);
    assert_eq!(configure[4], 0x04, "expected a Configure Request");
    assert!(
        !configure_has_option(&configure, 0x04),
        "ERTM must not be offered to a peer that did not advertise it"
    );
    assert_eq!(stack.l2cap_channel(cid).unwrap().mode, L2capMode::Basic);
}

#[test]
fn fcs_is_not_offered_when_the_peer_lacks_the_bit() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(13).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain(&mut stack);

    stack
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::accepting_ertm(672, SegmentedParams::new(), ertm_params(8)),
        )
        .unwrap();
    let cid = stack
        .l2cap_connect(now, handle, bt_classic_core::Psm::new(PSM).unwrap())
        .unwrap();

    let connect = poll_pdu(&mut stack, &controller, now);
    let mut data = Vec::new();
    data.extend_from_slice(&0x0042u16.to_le_bytes());
    data.extend_from_slice(&cid.raw().to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    let packet = l2cap_pdu(SIGNALING_CID, &signal_command(0x03, connect[5], &data));
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &packet)
        .unwrap();

    let query = poll_pdu(&mut stack, &controller, now);
    answer_feature_query_with_mask(&mut stack, now, handle, &query, 1 << 3);

    let configure = poll_pdu(&mut stack, &controller, now);
    assert_eq!(configure[4], 0x04, "expected a Configure Request");
    assert!(
        configure_has_option(&configure, 0x04),
        "ERTM was advertised and must be offered"
    );
    assert!(
        !configure_has_option(&configure, 0x05),
        "the FCS option requires the advertised bit"
    );
    assert_eq!(
        stack.l2cap_channel(cid).unwrap().mode,
        L2capMode::EnhancedRetransmission
    );
}

#[test]
fn malformed_ertm_configuration_closes_the_channel() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(1).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    setup_inbound_channel(&mut stack, &controller, now, handle);

    let request = l2cap_pdu(
        SIGNALING_CID,
        &signal_command(
            0x04,
            7,
            &[
                0x40, 0x00, 0x00, 0x00, // Destination CID and flags
                0x04, 0x08, 0x03, 0x08, 0x03, 0xc8, 0x00, 0xe0, 0x2e, 0xa0,
            ],
        ),
    );
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &request)
        .unwrap();

    let response = poll_pdu(&mut stack, &controller, now);
    assert_eq!(response[4], 0x05, "expected a Configure Response");
    assert_eq!(&response[12..14], &[0x02, 0x00], "result Rejected");
    assert_eq!(
        drain(&mut stack),
        vec![TestEvent::Closed {
            cid: ChannelId::new(0x0040).unwrap()
        }]
    );
}

#[test]
fn out_of_range_ertm_configuration_is_rejected_with_the_local_mode() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(1).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    setup_inbound_channel(&mut stack, &controller, now, handle);

    let request = l2cap_pdu(
        SIGNALING_CID,
        &signal_command(
            0x04,
            7,
            &[
                0x40, 0x00, 0x00, 0x00, // Destination CID and flags
                0x04, 0x09, 0x03, 0x00, 0x03, 0xc8, 0x00, 0xe0, 0x2e, 0xa0, 0x02,
            ],
        ),
    );
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &request)
        .unwrap();

    let response = poll_pdu(&mut stack, &controller, now);
    assert_eq!(response[4], 0x05, "expected a Configure Response");
    assert_eq!(&response[12..14], &[0x01, 0x00], "result Unacceptable");
    // §7.1.4 rule 2: the rejected parameters must be acceptable to this device,
    // so the response proposes the local Basic mode instead of echoing the
    // peer's out-of-range ERTM parameters (§5.4 part two).
    assert_eq!(
        &response[14..],
        &[
            0x04, 0x09, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00
        ],
        "the response must propose the local mode"
    );
    // The requester may retry with different parameters, so the channel stays
    // in the configuration state instead of being torn down.
    assert!(
        !drain(&mut stack)
            .iter()
            .any(|event| matches!(event, TestEvent::Closed { .. })),
        "an unacceptable option must not close the channel"
    );
    assert!(
        stack
            .l2cap_channel(ChannelId::new(0x0040).unwrap())
            .is_some()
    );
}

/// The peer channel identifier used by the manual exchanges below.
const PEER_CID: u16 = 0x0042;

/// Returns whether a configuration option list contains `wanted`.
fn option_present(options: &[u8], wanted: u8) -> bool {
    let mut offset = 0;
    while offset + 2 <= options.len() {
        let kind = options[offset];
        let len = usize::from(options[offset + 1]);
        if kind == wanted {
            return true;
        }
        offset += 2 + len;
    }
    false
}

/// Opens an outbound Streaming channel and returns its local CID and the
/// identifier of the Configure Request it emitted.
fn open_outbound_streaming(
    stack: &mut DefaultHost,
    controller: &FakeController,
    now: Instant,
    handle: ConnHandle,
) -> (ChannelId, u8) {
    let cid = stack
        .l2cap_connect_with_params(
            now,
            handle,
            bt_classic_core::Psm::new(PSM).unwrap(),
            L2capChannelParams::streaming(672, SegmentedParams::new(), 100),
        )
        .unwrap();

    let connect = poll_pdu(stack, controller, now);
    assert_eq!(connect[4], 0x02, "expected a Connection Request");

    let mut response = Vec::new();
    response.extend_from_slice(&PEER_CID.to_le_bytes());
    response.extend_from_slice(&cid.raw().to_le_bytes());
    response.extend_from_slice(&0u16.to_le_bytes());
    response.extend_from_slice(&0u16.to_le_bytes());
    let packet = l2cap_pdu(SIGNALING_CID, &signal_command(0x03, connect[5], &response));
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &packet)
        .unwrap();

    // A segmented preference queries the peer's Extended Feature Mask first.
    // Advertise ERTM, Streaming, and FCS so the initial request keeps Streaming.
    let query = poll_pdu(stack, controller, now);
    assert_eq!(query[4], 0x0a, "expected an Information Request");
    answer_feature_query_with_mask(
        stack,
        now,
        handle,
        &query,
        (1u32 << 3) | (1u32 << 4) | (1u32 << 5),
    );

    let configure = poll_pdu(stack, controller, now);
    assert_eq!(configure[4], 0x04, "expected a Configure Request");
    // The default MTU is omitted; the finite Flush Timeout (4 bytes) precedes
    // the RFC option.
    assert!(!configure_has_option(&configure, 0x01));
    assert_eq!(configure[12], 0x02, "expected the Flush Timeout option");
    let rfc = configure_option_offset(&configure, 0x04).expect("expected the Streaming RFC option");
    assert_eq!(configure[rfc + 2], L2capMode::Streaming.as_raw());
    (cid, configure[5])
}

/// Feeds the ERTM Configure Request a CSR-based sink sends after accepting a
/// Basic request. The timeout fields are zero, as in the captured trace.
fn feed_peers_ertm_request(
    stack: &mut DefaultHost,
    now: Instant,
    handle: ConnHandle,
    cid: ChannelId,
    identifier: u8,
) {
    let mut request = Vec::new();
    request.extend_from_slice(&cid.raw().to_le_bytes());
    request.extend_from_slice(&0u16.to_le_bytes());
    request.extend_from_slice(&[0x01, 0x02, 0xa0, 0x02]); // MTU 672
    request.extend_from_slice(&[0x02, 0x02, 0xff, 0xff]); // flush timeout
    request.extend_from_slice(&[
        0x04, 0x09, 0x03, 0x05, 0x0a, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x03,
    ]); // ERTM: window 5, max transmit 10, zero timeouts, MPS 960
    request.extend_from_slice(&[0x05, 0x01, 0x01]); // 16-bit FCS
    let packet = l2cap_pdu(SIGNALING_CID, &signal_command(0x04, identifier, &request));
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &packet)
        .unwrap();
}

/// Accepts one of our Configure Requests with a positive response.
fn accept_our_configure(
    stack: &mut DefaultHost,
    now: Instant,
    handle: ConnHandle,
    cid: ChannelId,
    identifier: u8,
) {
    let mut response = Vec::new();
    response.extend_from_slice(&cid.raw().to_le_bytes());
    response.extend_from_slice(&0u16.to_le_bytes());
    response.extend_from_slice(&0u16.to_le_bytes());
    let packet = l2cap_pdu(SIGNALING_CID, &signal_command(0x05, identifier, &response));
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &packet)
        .unwrap();
}

#[test]
fn ertm_request_after_local_config_is_renegotiated_before_the_response() {
    // The channel prefers Streaming and the peer requests ERTM, which has
    // higher §5.4 state-1 precedence. The replacement request must reach the
    // peer before our Configure Response. Once the peer has that response it
    // may open the channel, and a Configure Request on an open channel is a
    // reconfiguration that it rejects by closing the link.
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(1).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain(&mut stack);

    let (cid, configure_id) = open_outbound_streaming(&mut stack, &controller, now, handle);
    accept_our_configure(&mut stack, now, handle, cid, configure_id);

    feed_peers_ertm_request(&mut stack, now, handle, cid, 9);

    let replacement = poll_pdu(&mut stack, &controller, now);
    assert_eq!(
        replacement[4], 0x04,
        "the replacement Configure Request must be queued first"
    );
    assert!(
        !configure_has_option(&replacement, 0x01),
        "the default MTU is omitted"
    );
    let rfc = configure_option_offset(&replacement, 0x04).expect("expected the RFC option");
    assert_eq!(
        replacement[rfc + 2],
        L2capMode::EnhancedRetransmission.as_raw()
    );

    let accepted = poll_pdu(&mut stack, &controller, now);
    assert_eq!(accepted[4], 0x05, "expected a Configure Response");
    assert_eq!(accepted[5], 9);
    assert_eq!(&accepted[12..14], &[0x00, 0x00], "result Success");
    assert!(
        option_present(&accepted[14..], 0x04),
        "a positive ERTM response must carry the RFC option"
    );
    assert!(
        option_present(&accepted[14..], 0x05),
        "a positive ERTM response must carry the FCS option"
    );

    accept_our_configure(&mut stack, now, handle, cid, replacement[5]);

    let channel = stack.l2cap_channel(cid).unwrap();
    assert_eq!(channel.state, ChannelState::Open);
    assert_eq!(channel.mode, L2capMode::EnhancedRetransmission);
}

#[test]
fn ertm_request_while_a_configure_request_is_outstanding_answers_immediately() {
    // The peer asks for ERTM before answering our Streaming request. Since
    // ERTM has higher §5.4 precedence, the peer's request is accepted and its
    // Configure Response is sent immediately (§7.1 forbids blocking it). The
    // replacement Configure Request is reissued once our superseded request's
    // response arrives.
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(1).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain(&mut stack);

    let (cid, configure_id) = open_outbound_streaming(&mut stack, &controller, now, handle);

    feed_peers_ertm_request(&mut stack, now, handle, cid, 9);

    let accepted = poll_pdu(&mut stack, &controller, now);
    assert_eq!(accepted[4], 0x05);
    assert_eq!(
        accepted[5], 9,
        "the immediate response keeps its identifier"
    );
    assert_eq!(&accepted[12..14], &[0x00, 0x00], "result Success");

    accept_our_configure(&mut stack, now, handle, cid, configure_id);

    let replacement = poll_pdu(&mut stack, &controller, now);
    assert_eq!(replacement[4], 0x04, "expected the replacement request");
    let rfc = configure_option_offset(&replacement, 0x04).expect("expected the ERTM RFC option");
    assert_eq!(
        replacement[rfc + 2],
        L2capMode::EnhancedRetransmission.as_raw()
    );

    accept_our_configure(&mut stack, now, handle, cid, replacement[5]);

    let channel = stack.l2cap_channel(cid).unwrap();
    assert_eq!(channel.state, ChannelState::Open);
    assert_eq!(channel.mode, L2capMode::EnhancedRetransmission);
}
