//! M7.1 ERTM mode negotiation through the public stack API.
//!
//! The tests drive two sans-IO stacks over a simulated ACL link. They cover
//! the Basic/ERTM negotiation matrix, manual mode selection, policy rejection,
//! malformed configuration options, and the Basic-mode regression path.

mod support;

use bt_classic_core::{
    BdAddr, ChannelId, ChannelState, ConnHandle, DefaultStack, Error, ErtmParams, Event, Instant,
    L2capChannelParams, L2capMode, L2capModeMask, PbFlag, PsmPolicy, StackConfig, Status,
    hci::codes::op,
};
use support::fake_controller::FakeController;

const PEER_A: BdAddr = BdAddr::new([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
const PEER_B: BdAddr = BdAddr::new([0x66, 0x55, 0x44, 0x33, 0x22, 0x11]);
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
            Event::L2capChannelClosed { cid, .. } => TestEvent::Closed { cid },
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

fn ertm_params(tx_window: u8) -> ErtmParams {
    ErtmParams {
        tx_window,
        max_transmit: 3,
        retransmission_timeout: 200,
        monitor_timeout: 12_000,
        mps: 672,
        fcs: true,
    }
}

fn ertm_channel(tx_window: u8) -> L2capChannelParams {
    L2capChannelParams::enhanced_retransmission(672, ertm_params(tx_window))
}

struct Pair {
    a: DefaultStack,
    ca: FakeController,
    b: DefaultStack,
    cb: FakeController,
    handle: ConnHandle,
    now: Instant,
}

impl Pair {
    fn pump(&mut self) {
        pump(&mut self.a, &self.ca, &mut self.b, &self.cb, self.now);
    }
}

fn new_pair() -> Pair {
    let now = Instant::from_micros(0);
    let mut ca = FakeController::default();
    let mut cb = FakeController::default();
    ca.acl_mtu = 1024;
    cb.acl_mtu = 1024;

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

/// Establishes a channel and returns the local CIDs on both sides when the
/// channel remains open.
fn establish_pair(
    a_params: L2capChannelParams,
    b_policy: PsmPolicy,
    b_params: Option<L2capChannelParams>,
) -> (Pair, ChannelId, Option<ChannelId>) {
    let mut pair = new_pair();
    pair.b.register_psm(PSM, b_policy).unwrap();
    let cid_a = pair
        .a
        .l2cap_connect_with_params(pair.now, pair.handle, PSM, a_params)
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
        PsmPolicy::accepting_ertm(672, b_params.ertm),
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

    // M7.3 transmits ERTM I-frames over the negotiated channel.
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
    let policy = PsmPolicy::manual(672).with_accept_modes(L2capModeMask::ENHANCED_RETRANSMISSION);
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
fn ertm_is_rejected_by_a_basic_peer() {
    let mut pair = new_pair();
    pair.b.register_psm(PSM, PsmPolicy::accepting(672)).unwrap();
    let cid_a = pair
        .a
        .l2cap_connect_with_params(pair.now, pair.handle, PSM, ertm_channel(8))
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
fn basic_is_rejected_by_an_ertm_peer() {
    let mut pair = new_pair();
    pair.b
        .register_psm(PSM, PsmPolicy::accepting_ertm(672, ertm_params(8)))
        .unwrap();
    let cid_a = pair
        .a
        .l2cap_connect_with_params(pair.now, pair.handle, PSM, L2capChannelParams::basic(672))
        .unwrap();
    pair.pump();

    assert!(
        pair.a.l2cap_channel(cid_a).is_none(),
        "initiator kept a channel after the mode mismatch"
    );
    assert_eq!(pair.b.l2cap_channels().count(), 0);
}

#[test]
fn default_accept_checks_the_policy_mode_set() {
    let mut pair = new_pair();
    pair.b
        .register_psm(
            PSM,
            PsmPolicy::manual(672).with_accept_modes(L2capModeMask::ENHANCED_RETRANSMISSION),
        )
        .unwrap();
    let cid_a = pair
        .a
        .l2cap_connect_with_params(pair.now, pair.handle, PSM, ertm_channel(8))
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
    let mut pair = new_pair();
    pair.b.register_psm(PSM, PsmPolicy::manual(672)).unwrap();
    let cid_a = pair
        .a
        .l2cap_connect_with_params(pair.now, pair.handle, PSM, L2capChannelParams::basic(672))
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
            PSM,
            PsmPolicy::accepting(672)
                .with_mode(L2capMode::EnhancedRetransmission)
                .with_accept_modes(L2capModeMask::BASIC)
        ),
        Err(Error::InvalidParameter)
    );

    let mut invalid = ertm_params(8);
    invalid.tx_window = 0;
    assert_eq!(
        stack.register_psm(PSM, PsmPolicy::accepting_ertm(672, invalid)),
        Err(Error::InvalidParameter)
    );
}

#[test]
fn outbound_connect_validates_ertm_parameters() {
    let mut pair = new_pair();
    let mut invalid = ertm_params(8);
    invalid.monitor_timeout = 999;
    assert_eq!(
        pair.a.l2cap_connect_with_params(
            pair.now,
            pair.handle,
            PSM,
            L2capChannelParams::enhanced_retransmission(672, invalid),
        ),
        Err(Error::InvalidParameter)
    );
}

/// Creates one initialized stack with an inbound channel in the configuration
/// state and returns the identifier of the stack's Configure Request.
fn setup_inbound_channel(
    stack: &mut DefaultStack,
    controller: &FakeController,
    now: Instant,
    handle: ConnHandle,
) -> u8 {
    stack.register_psm(PSM, PsmPolicy::accepting(672)).unwrap();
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

#[test]
fn malformed_ertm_configuration_closes_the_channel() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(1).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain(&mut stack);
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
fn out_of_range_ertm_configuration_is_rejected_and_echoed() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(1).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain(&mut stack);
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
    assert_eq!(
        &response[14..],
        &[
            0x04, 0x09, 0x03, 0x00, 0x03, 0xc8, 0x00, 0xe0, 0x2e, 0xa0, 0x02,
        ],
        "the RFC option must be echoed"
    );
    assert_eq!(
        drain(&mut stack),
        vec![TestEvent::Closed {
            cid: ChannelId::new(0x0040).unwrap()
        }]
    );
}
