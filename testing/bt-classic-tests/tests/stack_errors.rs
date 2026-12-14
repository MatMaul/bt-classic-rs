mod support;

use bt_classic_core::{
    Command, DefaultHost, Error, Event, HostConfig, Instant, Status,
    hci::codes::{event_code, op},
};
use support::{fake_controller::FakeController, stack::establish_link};

#[test]
fn required_command_failure_reports_stage() {
    let now = Instant::from_micros(0);
    let mut stack = DefaultHost::new(HostConfig::default());
    let mut controller = FakeController::default();
    controller.set_status(op::RESET, Status::HARDWARE_FAILURE.raw());

    stack.init(now);
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    controller.complete_default(&mut stack, now, &commands[0]);

    assert_eq!(
        stack.poll_event(),
        Some(Event::InitFailed {
            stage: bt_classic_core::InitStage::Reset,
            status: Status::HARDWARE_FAILURE,
        })
    );
    assert!(!stack.is_initialized());
    assert!(stack.next_deadline().is_none());
    assert!(controller.poll_commands(&mut stack).is_empty());
}

#[test]
fn unsupported_optional_command_does_not_fail_initialization() {
    let now = Instant::from_micros(0);
    let mut stack = DefaultHost::new(HostConfig::default());
    let mut controller = FakeController::default();
    controller.set_status(
        op::WRITE_SIMPLE_PAIRING_MODE,
        Status::UNSUPPORTED_FEATURE.raw(),
    );

    stack.init(now);
    let outcome = controller.run_until_ready(&mut stack, now).unwrap();
    assert!(
        outcome
            .commands
            .iter()
            .any(|command| command.opcode == op::WRITE_SIMPLE_PAIRING_MODE)
    );
    assert!(stack.is_initialized());
}

#[test]
fn command_status_failure_aborts_initialization() {
    let now = Instant::from_micros(0);
    let mut stack = DefaultHost::new(HostConfig::default());
    let controller = FakeController::default();

    stack.init(now);
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    controller.command_status(&mut stack, now, commands[0].opcode, Status::PAGE_TIMEOUT);

    assert_eq!(
        stack.poll_event(),
        Some(Event::InitFailed {
            stage: bt_classic_core::InitStage::Reset,
            status: Status::PAGE_TIMEOUT,
        })
    );
    assert!(!stack.is_initialized());
}

#[test]
fn malformed_event_leaves_stack_usable() {
    let now = Instant::from_micros(0);
    let mut stack = DefaultHost::new(HostConfig::default());
    let controller = FakeController::default();

    assert_eq!(
        stack.handle_hci_event(now, event_code::COMMAND_COMPLETE, &[0x01]),
        Err(Error::Malformed)
    );
    assert_eq!(
        stack.handle_hci_event(now, event_code::COMMAND_STATUS, &[0x00]),
        Err(Error::Malformed)
    );
    assert!(!stack.is_initialized());

    stack.init(now);
    controller.run_until_ready(&mut stack, now).unwrap();
    assert!(stack.is_initialized());
}

#[test]
fn unknown_event_is_ignored() {
    let now = Instant::from_micros(0);
    let mut stack = DefaultHost::new(HostConfig::default());
    assert_eq!(stack.handle_hci_event(now, 0xfe, &[1, 2, 3]), Ok(()));
    assert!(stack.poll_event().is_none());
}

#[test]
fn completion_for_wrong_opcode_is_ignored() {
    let now = Instant::from_micros(0);
    let mut stack = DefaultHost::new(HostConfig::default());
    let controller = FakeController::default();

    stack.init(now);
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands[0].opcode, op::RESET);
    let deadline = stack.next_deadline().unwrap();

    controller.command_complete(&mut stack, now, op::READ_BD_ADDR, &[0x00]);
    assert_eq!(
        stack.next_deadline(),
        Some(deadline),
        "the in-flight command must still be waiting"
    );

    controller.command_complete(&mut stack, now, op::RESET, &[0x00]);
    controller.run_until_ready(&mut stack, now).unwrap();
    assert!(stack.is_initialized());
}

#[test]
fn hardware_error_event_is_delivered() {
    let now = Instant::from_micros(0);
    let mut stack = DefaultHost::new(HostConfig::default());

    stack
        .handle_hci_event(now, event_code::HARDWARE_ERROR, &[0x42])
        .unwrap();
    assert_eq!(
        stack.poll_event(),
        Some(Event::HardwareError { code: 0x42 })
    );
}

#[test]
fn retry_init_drops_links_the_reset_forgot() {
    let now = Instant::from_micros(0);
    let mut stack = DefaultHost::new(HostConfig::default());
    let controller = FakeController::default();

    stack.init(now);
    controller
        .run_until_ready(&mut stack, now)
        .expect("initialization should succeed");

    let handle = bt_classic_core::ConnHandle::new(0x0001).unwrap();
    let peer = bt_classic_core::BdAddr::new([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
    establish_link(&mut stack, &controller, now, handle, peer);
    assert!(stack.connection(handle).is_some());

    // Fault the command channel; recovery reruns the sequence from `Reset`.
    stack.set_page_timeout(0x2000).unwrap();
    controller.poll_commands(&mut stack);
    let deadline = stack.next_deadline().expect("runtime command timeout");
    stack.handle_timeout(deadline);
    assert!(stack.is_faulted());
    assert!(stack.retry_init(deadline));

    // `HCI_Reset` dropped the controller's link without a
    // `Disconnection Complete`; the host must not keep the phantom record.
    assert!(stack.connection(handle).is_none());
    assert_eq!(stack.connections().count(), 0);

    // The application still learns that the link is gone.
    let mut disconnected = false;
    while let Some(event) = stack.poll_event() {
        if let Event::Disconnected {
            handle: event_handle,
            ..
        } = event
        {
            assert_eq!(event_handle, handle);
            disconnected = true;
        }
    }
    assert!(disconnected, "reset must report the dropped link");

    // Recovery reaches `Ready` and the peer can be paged again.
    controller
        .run_until_ready(&mut stack, deadline)
        .expect("recovery should succeed");
    assert!(stack.is_initialized());
    assert!(stack.connect(deadline, peer).is_ok());
}

#[test]
fn command_timeout_after_ready_recovers_after_reset() {
    let now = Instant::from_micros(0);
    let mut stack = DefaultHost::new(HostConfig::default());
    let controller = FakeController::default();

    stack.init(now);
    controller
        .run_until_ready(&mut stack, now)
        .expect("initialization should succeed");
    assert!(stack.is_initialized());

    stack.set_page_timeout(0x2000).unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].opcode, op::WRITE_PAGE_TIMEOUT);

    let deadline = stack
        .next_deadline()
        .expect("the runtime command should be timed");
    stack.handle_timeout(deadline);

    assert!(stack.is_faulted());
    assert!(!stack.is_initialized());
    assert_eq!(stack.command_credits(), 0);
    assert!(stack.next_deadline().is_none());
    assert!(
        controller.poll_commands(&mut stack).is_empty(),
        "a faulted host must not emit commands"
    );

    // A late completion for the timed-out command is stale: it must not
    // restore the credit or complete the operation twice.
    controller.command_complete(&mut stack, deadline, op::WRITE_PAGE_TIMEOUT, &[0x00]);
    assert_eq!(stack.command_credits(), 0);
    assert!(stack.is_faulted());
    assert!(controller.poll_commands(&mut stack).is_empty());

    // The documented recovery path restarts initialization with Reset, whose
    // response reports the controller's command credit again.
    assert!(stack.retry_init(deadline));
    let outcome = controller
        .run_until_ready(&mut stack, deadline)
        .expect("recovery should succeed");
    assert_eq!(outcome.commands.first().unwrap().opcode, op::RESET);
    assert!(stack.is_initialized());
    assert!(!stack.is_faulted());
    assert_eq!(stack.command_credits(), 1);

    // The command channel works again.
    stack.set_page_timeout(0x2000).unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].opcode, op::WRITE_PAGE_TIMEOUT);
}

#[test]
fn init_is_idempotent() {
    let now = Instant::from_micros(0);
    let mut stack = DefaultHost::new(HostConfig::default());

    stack.init(now);
    let first = stack.poll_command().expect("Reset should be queued");
    stack.init(now);
    assert!(
        stack.poll_command().is_none(),
        "a repeated init must not queue another command while one is in flight"
    );
    assert_eq!(first, Command::Reset);
}
