//! M6.3 golden vectors: L2CAP signaling through the stack.
//!
//! The corpus supplies complete L2CAP PDUs and the expected outgoing PDUs for
//! scripted scenarios. Scenario setup is deterministic: the link is
//! established with the fake controller and local CIDs start at `0x0040`.

mod support;

use bt_classic_sansio::{
    ConnHandle, DefaultStack, Event, Instant, PbFlag, PsmPolicy, StackConfig, Status,
    hci::codes::op,
};
use bt_classic_test_vectors::{L2capScenario, load};
use support::fake_controller::FakeController;

const PEER_A: bt_classic_sansio::BdAddr =
    bt_classic_sansio::BdAddr::new([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
const PSM: u16 = 0x1001;
const SIGNALING_CID: u16 = 0x0001;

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
    peer: bt_classic_sansio::BdAddr,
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

fn event_tag(event: Event<'_>) -> Option<&'static str> {
    Some(match event {
        Event::L2capChannelRequest { .. } => "ChannelRequest",
        Event::L2capChannelOpened { .. } => "ChannelOpened",
        Event::L2capChannelClosed { .. } => "ChannelClosed",
        Event::L2capData { .. } => "L2capData",
        Event::L2capTxReady { .. } => "L2capTxReady",
        Event::RxOverrun { .. } => "RxOverrun",
        Event::SecurityRequired { .. } => "SecurityRequired",
        _ => return None,
    })
}

fn drain_l2cap_events(stack: &mut DefaultStack) -> Vec<String> {
    let mut tags = Vec::new();
    while let Some(event) = stack.poll_event() {
        if let Some(tag) = event_tag(event) {
            tags.push(tag.to_string());
        }
    }
    tags
}

/// Creates an inbound channel in the configuration state and returns the
/// identifier of the stack's Configure Request.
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

fn setup_inbound_open(
    stack: &mut DefaultStack,
    controller: &FakeController,
    now: Instant,
    handle: ConnHandle,
) {
    let configure_id = setup_inbound_channel(stack, controller, now, handle);

    let response = l2cap_pdu(
        SIGNALING_CID,
        &signal_command(0x05, configure_id, &[0x40, 0x00, 0x00, 0x00, 0x00, 0x00]),
    );
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &response)
        .unwrap();

    let request = l2cap_pdu(
        SIGNALING_CID,
        &signal_command(
            0x04,
            0x02,
            &[0x40, 0x00, 0x00, 0x00, 0x01, 0x02, 0xa0, 0x02],
        ),
    );
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &request)
        .unwrap();

    let response = poll_pdu(stack, controller, now);
    assert_eq!(response[4], 0x05, "expected a Configure Response");
}

struct Harness {
    stack: DefaultStack,
    controller: FakeController,
    now: Instant,
    handle: ConnHandle,
}

fn harness(scenario: L2capScenario) -> Harness {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(1).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    drain_l2cap_events(&mut stack);

    match scenario {
        L2capScenario::Connected => {}
        L2capScenario::AutoAcceptPsm => {
            stack.register_psm(PSM, PsmPolicy::accepting(672)).unwrap();
        }
        L2capScenario::ManualAcceptPsm => {
            stack.register_psm(PSM, PsmPolicy::manual(672)).unwrap();
        }
        L2capScenario::InboundChannel => {
            setup_inbound_channel(&mut stack, &controller, now, handle);
        }
        L2capScenario::InboundOpen => {
            setup_inbound_open(&mut stack, &controller, now, handle);
        }
        L2capScenario::OutboundChannel => {
            stack.l2cap_connect(now, handle, PSM).unwrap();
            let _ = poll_pdu(&mut stack, &controller, now);
        }
    }

    drain_l2cap_events(&mut stack);
    Harness {
        stack,
        controller,
        now,
        handle,
    }
}

#[test]
fn stack_signaling_vectors_match_the_corpus() {
    let corpus = load().expect("embedded L2CAP stack vectors must validate");
    assert!(!corpus.l2cap_stack.is_empty());

    for vector in &corpus.l2cap_stack {
        let mut harness = harness(vector.scenario);
        let result = harness.stack.handle_acl_data(
            harness.now,
            harness.handle,
            PbFlag::Complete,
            &vector.inject,
        );
        if vector.expect.malformed {
            assert_eq!(
                result,
                Err(bt_classic_sansio::Error::Malformed),
                "{}: expected a malformed PDU",
                vector.id
            );
        } else {
            result.unwrap_or_else(|error| panic!("{}: {error:?}", vector.id));
        }

        let mut responses = Vec::new();
        let mut buffer = [0u8; 1024];
        while let Some(tx) = harness.stack.poll_acl(&mut buffer) {
            assert_eq!(tx.pb, PbFlag::Complete, "{}: fragmented PDU", vector.id);
            let handle = tx.handle;
            let data = tx.data.to_vec();
            harness
                .controller
                .completed_packets(&mut harness.stack, harness.now, handle, 1);
            responses.push(data);
        }

        assert_eq!(
            responses, vector.expect.responses,
            "{}: outgoing PDUs",
            vector.id
        );
        assert_eq!(
            harness.stack.l2cap_protocol_errors(),
            vector.expect.protocol_errors,
            "{}: protocol errors",
            vector.id
        );
        assert_eq!(
            drain_l2cap_events(&mut harness.stack),
            vector.expect.events,
            "{}: events",
            vector.id
        );
    }
}
