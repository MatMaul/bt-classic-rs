mod support;

use bt_classic_core::{ConnHandle, Error, Instant, PbFlag, StackConfig, Status, hci::codes::op};
use support::{
    fake_controller::FakeController,
    stack::{initialized, initialized_with},
};

/// Config that enables host flow control, so the advertised ACL buffer count
/// is a real credit limit.
fn flow_controlled() -> StackConfig {
    StackConfig {
        controller_to_host_flow_control: true,
        ..StackConfig::default()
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
    assert_eq!(first.pb, PbFlag::Complete);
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
fn rejected_flow_control_does_not_stall_acl_transmission() {
    // Some controllers reject the synchronous bit in `Set Controller To Host
    // Flow Control`. Without the command nothing decrements the outstanding
    // count, so the advertised buffer count must not gate transmission.
    let now = Instant::from_micros(0);
    let mut controller = FakeController::default();
    controller.acl_packets = 1;
    controller.set_status(
        op::SET_CONTROLLER_TO_HOST_FLOW_CONTROL,
        Status::COMMAND_DISALLOWED.raw(),
    );
    let mut stack = initialized_with(&controller, flow_controlled(), now);
    let handle = ConnHandle::new(1).unwrap();

    let mut out = [0u8; 16];
    for byte in 0..3u8 {
        stack.queue_acl(handle, PbFlag::Complete, &[byte]).unwrap();
        let tx = stack.poll_acl(&mut out).unwrap();
        assert_eq!(tx.data, &[byte]);
    }
    assert_eq!(stack.outstanding_acl_packets(), 3);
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
