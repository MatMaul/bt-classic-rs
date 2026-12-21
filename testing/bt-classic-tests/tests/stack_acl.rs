mod support;

use bt_classic_core::HostConfig;
use bt_core::{
    AclHeader, AclPacket, BroadcastFlag, ConnHandle, Error, Instant, PbFlag, Status,
    hci::codes::{event_code, op},
};
use support::{
    fake_controller::FakeController,
    stack::{
        PEER_A, PEER_B, establish_link, initialized, initialized_with, l2cap_pdu, poll_pdu,
        signal_command,
    },
};

/// Config that enables host flow control, so the advertised ACL buffer count
/// is a real credit limit.
fn flow_controlled() -> HostConfig {
    HostConfig {
        controller_to_host_flow_control: true,
        ..HostConfig::default()
    }
}

#[test]
fn acl_credits_limit_and_restore_transmission() {
    let now = Instant::from_micros(0);
    let mut controller = FakeController::default();
    controller.acl_packets = 1;
    // The controller accepts `Set Controller To Host Flow Control`, so it
    // reports completions and the buffer count limits transmission.
    let mut stack = initialized_with(&controller, flow_controlled(), now);
    let handle = ConnHandle::new(1).unwrap();

    stack
        .queue_acl(handle, PbFlag::Complete, &[1, 2, 3])
        .unwrap();
    stack
        .queue_acl(handle, PbFlag::Complete, &[4, 5, 6])
        .unwrap();

    let mut out = [0u8; 16];
    let first = stack.poll_acl(&mut out).unwrap();
    assert_eq!(first.handle, handle);
    assert_eq!(first.pb, PbFlag::FirstNonFlushable);
    assert_eq!(first.data, &[1, 2, 3]);
    assert_eq!(stack.outstanding_acl_packets(), 1);

    assert!(
        stack.poll_acl(&mut out).is_none(),
        "the single controller credit is exhausted"
    );

    controller.completed_packets(&mut stack, now, handle, 1);
    assert_eq!(stack.outstanding_acl_packets(), 0);

    let second = stack.poll_acl(&mut out).unwrap();
    assert_eq!(second.data, &[4, 5, 6]);
}

#[test]
fn flush_occurred_does_not_return_acl_credit_twice() {
    let now = Instant::from_micros(0);
    let mut controller = FakeController::default();
    controller.acl_packets = 1;
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(1).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);

    stack
        .queue_acl(handle, PbFlag::Complete, &[1, 2, 3])
        .unwrap();
    stack
        .queue_acl(handle, PbFlag::Complete, &[4, 5, 6])
        .unwrap();
    let mut out = [0u8; 16];
    assert!(stack.poll_acl(&mut out).is_some());
    assert_eq!(stack.outstanding_acl_packets(), 1);
    assert_eq!(stack.outstanding_acl_packets_for(handle), Some(1));

    // Flush Occurred removes the controller's pending data, but the buffer is
    // freed and reported through `Number Of Completed Packets` (Vol 4 Part E
    // §4.1, §4.1.1, §7.7.17). It must not decrement the credit itself.
    controller.event(
        &mut stack,
        now,
        event_code::FLUSH_OCCURRED,
        &handle.raw().to_le_bytes(),
    );
    assert_eq!(stack.outstanding_acl_packets(), 1);
    assert_eq!(stack.outstanding_acl_packets_for(handle), Some(1));
    assert!(
        stack.poll_acl(&mut out).is_none(),
        "the controller credit is still occupied until it reports completion"
    );

    controller.completed_packets(&mut stack, now, handle, 1);
    assert_eq!(stack.outstanding_acl_packets(), 0);
    assert_eq!(stack.outstanding_acl_packets_for(handle), Some(0));
    let second = stack.poll_acl(&mut out).expect("credit restored");
    assert_eq!(second.data, &[4, 5, 6]);
}

#[test]
fn disconnection_returns_outstanding_acl_credit() {
    let now = Instant::from_micros(0);
    let mut controller = FakeController::default();
    controller.acl_packets = 1;
    let mut stack = initialized_with(&controller, flow_controlled(), now);
    let handle = ConnHandle::new(1).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);

    stack
        .queue_acl(handle, PbFlag::Complete, &[1, 2, 3])
        .unwrap();
    let mut out = [0u8; 16];
    assert!(stack.poll_acl(&mut out).is_some());
    assert_eq!(stack.outstanding_acl_packets(), 1);

    // The controller frees the buffers for a disconnected handle and does not
    // report them in `Number Of Completed Packets` (Vol 4 Part E §4.3).
    controller.disconnection_complete(
        &mut stack,
        now,
        Status::SUCCESS,
        handle,
        Status::REMOTE_USER_TERMINATED_CONNECTION,
    );
    assert_eq!(stack.outstanding_acl_packets(), 0);

    // The freed credit must let another link transmit.
    let second = ConnHandle::new(2).unwrap();
    establish_link(&mut stack, &controller, now, second, PEER_B);
    stack
        .queue_acl(second, PbFlag::Complete, &[4, 5, 6])
        .unwrap();
    assert!(
        stack.poll_acl(&mut out).is_some(),
        "ACL credit must be reusable after disconnect"
    );
}

#[test]
fn acl_credits_gate_without_controller_to_host_flow_control() {
    // Host-to-controller ACL credit accounting is independent of
    // `Set Controller To Host Flow Control`, which enables the opposite
    // direction (Core Vol 4 Part E §4.1.1).
    let now = Instant::from_micros(0);
    let mut controller = FakeController::default();
    controller.acl_packets = 1;
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(1).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);

    stack
        .queue_acl(handle, PbFlag::Complete, &[1, 2, 3])
        .unwrap();
    stack
        .queue_acl(handle, PbFlag::Complete, &[4, 5, 6])
        .unwrap();
    let mut out = [0u8; 16];
    assert!(stack.poll_acl(&mut out).is_some());
    assert!(
        stack.poll_acl(&mut out).is_none(),
        "the single controller credit is exhausted"
    );

    controller.completed_packets(&mut stack, now, handle, 1);
    let tx = stack.poll_acl(&mut out).unwrap();
    assert_eq!(tx.data, &[4, 5, 6]);
}

#[test]
fn inbound_acl_packets_return_host_buffers() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, flow_controlled(), now);
    let handle = ConnHandle::new(1).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);

    // The payload need not belong to an open L2CAP channel: the controller's
    // buffer is free as soon as the stack has copied the packet.
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &[0, 0, 0, 0])
        .unwrap();
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &[0, 0, 0, 0])
        .unwrap();

    let command = stack.poll_command().expect("host completion command");
    assert_eq!(command.opcode(), op::HOST_NUMBER_OF_COMPLETED_PACKETS);
    let mut packet = [0u8; 259];
    let len = command.encode(&mut packet).unwrap();
    assert_eq!(&packet[3..len], &[1, 0x01, 0x00, 0x02, 0x00]);
    assert!(
        stack.poll_command().is_none(),
        "one command drains the count"
    );
}

#[test]
fn inbound_acl_packet_for_an_unknown_handle_returns_host_buffer() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized_with(&controller, flow_controlled(), now);
    let unknown = ConnHandle::new(0x0abc).unwrap();

    // L2CAP rejects the unknown handle, but the controller buffer was still
    // consumed and must be returned.
    assert_eq!(
        stack.handle_acl_data(now, unknown, PbFlag::Complete, &[0, 0, 0, 0]),
        Err(Error::NotFound)
    );

    let command = stack
        .poll_command()
        .expect("a consumed buffer must be returned even for an unknown handle");
    assert_eq!(command.opcode(), op::HOST_NUMBER_OF_COMPLETED_PACKETS);
    let mut packet = [0u8; 259];
    let len = command.encode(&mut packet).unwrap();
    assert_eq!(
        &packet[3..len],
        &[1, 0xbc, 0x0a, 0x01, 0x00],
        "the completion names the unknown handle"
    );
}

#[test]
fn inbound_acl_packets_do_not_return_buffers_without_flow_control() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(1).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);

    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &[0, 0, 0, 0])
        .unwrap();
    assert!(
        stack.poll_command().is_none(),
        "there is no host flow control to replenish"
    );
}

#[test]
fn acl_message_larger_than_controller_mtu_is_fragmented() {
    let now = Instant::from_micros(0);
    let mut controller = FakeController::default();
    controller.acl_mtu = 4;
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(2).unwrap();
    let data = [0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9];

    assert_eq!(stack.max_acl_fragment(), 4);
    stack.queue_acl(handle, PbFlag::Complete, &data).unwrap();

    let mut out = [0u8; 4];
    let first = stack.poll_acl(&mut out).unwrap();
    assert_eq!(first.pb, PbFlag::FirstNonFlushable);
    assert_eq!(first.data, &data[..4]);

    let second = stack.poll_acl(&mut out).unwrap();
    assert_eq!(second.pb, PbFlag::Continuing);
    assert_eq!(second.data, &data[4..8]);

    let third = stack.poll_acl(&mut out).unwrap();
    assert_eq!(third.pb, PbFlag::Continuing);
    assert_eq!(third.data, &data[8..]);
    assert_eq!(stack.outstanding_acl_packets(), 3);
}

#[test]
fn acl_payload_larger_than_host_buffer_is_rejected() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(1).unwrap();
    let data = [0u8; 1025];

    assert_eq!(
        stack.queue_acl(handle, PbFlag::Complete, &data),
        Err(Error::BufferTooSmall)
    );
}

#[test]
fn completed_packets_for_unknown_handles_is_counted() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let unknown = ConnHandle::new(0x0abc).unwrap();

    controller.completed_packets(&mut stack, now, unknown, 3);

    assert_eq!(stack.outstanding_acl_packets(), 0);
    assert_eq!(stack.unknown_completed_packets(), 3);
}

/// A complete L2CAP PDU that fits in one ACL packet defaults to the
/// first-non-flushable packet-boundary flag on the wire, and the peer must
/// still decode the PDU.
#[test]
fn complete_pdu_is_written_as_non_flushable_on_the_wire() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(9).unwrap();
    establish_link(&mut stack, &controller, now, handle, PEER_A);
    while stack.poll_event().is_some() {}

    // Signal an Echo Request on the signaling channel as one ACL payload.
    let payload = l2cap_pdu(0x0001, &signal_command(0x08, 1, &[0xaa, 0xbb]));
    let header = AclHeader::new(handle, PbFlag::Complete, BroadcastFlag::PointToPoint);
    let mut wire = [0u8; 4 + 16];
    assert_eq!(header.write(&mut wire, payload.len() as u16).unwrap(), 4);
    wire[4..4 + payload.len()].copy_from_slice(&payload);

    let parsed = AclPacket::parse(&wire[..4 + payload.len()]).unwrap();
    assert_eq!(
        parsed.header.pb,
        PbFlag::FirstNonFlushable,
        "an unfragmented PDU must default to the non-flushable packet-boundary flag"
    );

    stack
        .handle_acl_data(now, parsed.header.handle, parsed.header.pb, parsed.data)
        .unwrap();
    let response = poll_pdu(&mut stack, &controller, now);
    assert_eq!(&response[4..6], &[0x09, 1]);
    assert_eq!(&response[8..], &[0xaa, 0xbb]);
}
