//! Golden vectors: L2CAP signaling through the stack.
//!
//! The corpus supplies complete L2CAP PDUs and the expected outgoing PDUs for
//! scripted scenarios. Scenario setup is deterministic: the link is
//! established with the fake controller and local CIDs start at `0x0040`.

mod support;

use bt_classic_core::{DefaultHost, Event, L2capModeMask, PsmPolicy};
use bt_classic_test_vectors::{L2capScenario, load};
use bt_core::{ConnHandle, Instant, PbFlag};
use support::{
    fake_controller::FakeController,
    stack::{PEER_A, establish_link, initialized, l2cap_pdu, poll_pdu, signal_command},
};

const PSM: u16 = 0x1001;
const SIGNALING_CID: u16 = 0x0001;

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

fn drain_l2cap_events(stack: &mut DefaultHost) -> Vec<String> {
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
///
/// The PSM only accepts Basic mode so the rejection vectors stay meaningful;
/// [`setup_inbound_channel_any_mode`] registers a policy whose accept mask
/// covers every mode while still preferring Basic (which wins in state 1).
fn setup_inbound_channel(
    stack: &mut DefaultHost,
    controller: &FakeController,
    now: Instant,
    handle: ConnHandle,
) -> u8 {
    setup_inbound_channel_with(stack, controller, now, handle, L2capModeMask::BASIC)
}

fn setup_inbound_channel_any_mode(
    stack: &mut DefaultHost,
    controller: &FakeController,
    now: Instant,
    handle: ConnHandle,
) -> u8 {
    let configure_id =
        setup_inbound_channel_with(stack, controller, now, handle, L2capModeMask::ALL);
    // Complete this side's configuration so a replacement request can be sent
    // as soon as the peer switches the mode.
    let response = l2cap_pdu(
        SIGNALING_CID,
        &signal_command(0x05, configure_id, &[0x40, 0x00, 0x00, 0x00, 0x00, 0x00]),
    );
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &response)
        .unwrap();
    configure_id
}

fn setup_inbound_channel_with(
    stack: &mut DefaultHost,
    controller: &FakeController,
    now: Instant,
    handle: ConnHandle,
    accept_modes: L2capModeMask,
) -> u8 {
    stack
        .register_psm(
            bt_classic_core::Psm::new(PSM).unwrap(),
            PsmPolicy::accepting(672).with_accept_modes(accept_modes),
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

fn setup_inbound_open(
    stack: &mut DefaultHost,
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
    stack: DefaultHost,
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
            stack
                .register_psm(
                    bt_classic_core::Psm::new(PSM).unwrap(),
                    PsmPolicy::accepting(672),
                )
                .unwrap();
        }
        L2capScenario::ManualAcceptPsm => {
            stack
                .register_psm(
                    bt_classic_core::Psm::new(PSM).unwrap(),
                    PsmPolicy::manual(672),
                )
                .unwrap();
        }
        L2capScenario::InboundChannel => {
            setup_inbound_channel(&mut stack, &controller, now, handle);
        }
        L2capScenario::InboundChannelAnyMode => {
            setup_inbound_channel_any_mode(&mut stack, &controller, now, handle);
        }
        L2capScenario::InboundOpen => {
            setup_inbound_open(&mut stack, &controller, now, handle);
        }
        L2capScenario::OutboundChannel => {
            stack
                .l2cap_connect(now, handle, bt_classic_core::Psm::new(PSM).unwrap())
                .unwrap();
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
                Err(bt_core::Error::Malformed),
                "{}: expected a malformed PDU",
                vector.id
            );
        } else {
            result.unwrap_or_else(|error| panic!("{}: {error:?}", vector.id));
        }

        let mut responses = Vec::new();
        let mut buffer = [0u8; 1024];
        while let Some(tx) = harness.stack.poll_acl(&mut buffer) {
            assert_eq!(
                tx.pb,
                PbFlag::FirstNonFlushable,
                "{}: signaling traffic must be non-flushable",
                vector.id
            );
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
