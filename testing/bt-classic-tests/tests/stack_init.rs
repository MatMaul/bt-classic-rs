mod support;

use bt_classic_core::{BdAddr, DefaultHost, Event, HostConfig, Instant, Status, hci::codes::op};
use support::fake_controller::FakeController;

#[test]
fn initialization_reaches_ready() {
    let now = Instant::from_micros(0);
    let mut stack = DefaultHost::new(HostConfig::default());
    let controller = FakeController::default();

    stack.init(now);
    let outcome = controller
        .run_until_ready(&mut stack, now)
        .expect("initialization should succeed");

    let opcodes: Vec<u16> = outcome
        .commands
        .iter()
        .map(|command| command.opcode)
        .collect();
    assert_eq!(
        opcodes,
        vec![
            op::RESET,
            op::READ_LOCAL_VERSION_INFORMATION,
            op::READ_BD_ADDR,
            op::READ_BUFFER_SIZE,
            op::READ_LOCAL_SUPPORTED_FEATURES,
            op::SET_EVENT_MASK,
            op::SET_EVENT_MASK_PAGE_2,
            op::WRITE_SIMPLE_PAIRING_MODE,
            op::WRITE_SECURE_CONNECTIONS_HOST_SUPPORT,
            op::WRITE_LOCAL_NAME,
            op::WRITE_CLASS_OF_DEVICE,
            op::WRITE_INQUIRY_MODE,
            op::WRITE_SCAN_ENABLE,
            op::WRITE_PAGE_TIMEOUT,
            op::WRITE_CONNECTION_ACCEPT_TIMEOUT,
        ]
    );

    assert!(stack.is_initialized());
    assert_eq!(outcome.ready.0, BdAddr::new(controller.bd_addr));
    assert_eq!(outcome.ready.1, 1024);
    assert_eq!(stack.bd_addr(), Some(BdAddr::new(controller.bd_addr)));
    assert_eq!(stack.controller_acl_mtu(), 1024);
    assert_eq!(stack.local_version().unwrap().lmp_version, 0x0b);
    assert_eq!(stack.local_features(), controller.local_features);
    assert_eq!(stack.command_credits(), 1);
    assert_eq!(stack.init_stage(), None);
    assert!(stack.next_deadline().is_none());

    let mut ready_events = 0;
    while let Some(event) = stack.poll_event() {
        if let Event::Ready { .. } = event {
            ready_events += 1;
        }
    }
    assert_eq!(ready_events, 0, "the controller harness drained Ready");
}

#[test]
fn flow_control_and_host_buffers_omit_sco_when_not_routed_over_hci() {
    let now = Instant::from_micros(0);
    let config = HostConfig {
        controller_to_host_flow_control: true,
        host_acl_mtu: 512,
        host_sco_mtu: 40,
        host_sco_packets: 3,
        ..HostConfig::default()
    };

    let mut stack = DefaultHost::new(config);
    let controller = FakeController::default();

    stack.init(now);
    let outcome = controller.run_until_ready(&mut stack, now).unwrap();
    let command = outcome
        .commands
        .iter()
        .find(|command| command.opcode == op::HOST_BUFFER_SIZE)
        .expect("Host Buffer Size should be sent");

    // `Host_Total_Num_Synchronous_Data_Packets` is zero when the host does not
    // consume SCO over HCI, even if the configuration carries a count.
    assert_eq!(
        &command.packet[3..],
        &[0x00, 0x02, 40, 0x08, 0x00, 0x00, 0x00]
    );

    let flow_control = outcome
        .commands
        .iter()
        .find(|command| command.opcode == op::SET_CONTROLLER_TO_HOST_FLOW_CONTROL)
        .expect("Set Controller To Host Flow Control should be sent");
    assert_eq!(
        &flow_control.packet[3..],
        &[0x01],
        "only ACL completion reporting is enabled when SCO is not routed over HCI"
    );
}

#[test]
fn sco_over_hci_routes_synchronous_audio_on_a_broadcom_controller() {
    let now = Instant::from_micros(0);
    let config = HostConfig {
        controller_to_host_flow_control: true,
        sco_over_hci: true,
        ..HostConfig::default()
    };
    let mut stack = DefaultHost::new(config);
    // The default fake controller reports manufacturer 0x000f (Broadcom).
    let controller = FakeController::default();

    stack.init(now);
    let outcome = controller.run_until_ready(&mut stack, now).unwrap();

    let routing = outcome
        .commands
        .iter()
        .find(|command| command.opcode == op::WRITE_SCO_PCM_INT_PARAM)
        .expect("the Broadcom SCO routing command should be sent");
    assert_eq!(
        routing.packet,
        [0x1c, 0xfc, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00]
    );

    let flow_control = outcome
        .commands
        .iter()
        .find(|command| command.opcode == op::SET_CONTROLLER_TO_HOST_FLOW_CONTROL)
        .expect("controller-to-host flow control should be enabled");
    assert_eq!(
        &flow_control.packet[3..],
        &[0x03],
        "synchronous flow control is requested only when SCO is routed over HCI"
    );

    let host_buffers = outcome
        .commands
        .iter()
        .find(|command| command.opcode == op::HOST_BUFFER_SIZE)
        .expect("Host Buffer Size should be sent");
    assert_eq!(
        &host_buffers.packet[3..],
        &[0x00, 0x04, 60, 0x08, 0x00, 0x04, 0x00],
        "the configured synchronous buffers are advertised when SCO is over HCI"
    );

    let flow_control = outcome
        .commands
        .iter()
        .find(|command| command.opcode == op::WRITE_SYNCHRONOUS_FLOW_CONTROL_ENABLE)
        .expect("synchronous flow control reporting should be enabled");
    assert_eq!(flow_control.packet, [0x2f, 0x0c, 0x01, 0x01]);
}

#[test]
fn synchronous_flow_control_falls_back_to_acl_only() {
    let now = Instant::from_micros(0);
    let config = HostConfig {
        controller_to_host_flow_control: true,
        sco_over_hci: true,
        ..HostConfig::default()
    };
    let mut stack = DefaultHost::new(config);
    let controller = FakeController::default();
    stack.init(now);

    let mut commands = Vec::new();
    let mut ready = false;
    for _ in 0..64 {
        let polled = controller.poll_commands(&mut stack);
        if polled.is_empty() {
            while let Some(event) = stack.poll_event() {
                if let Event::Ready { .. } = event {
                    ready = true;
                }
            }
            break;
        }
        for command in polled {
            // Reject the combined value as a controller without synchronous
            // flow control support would, then accept the ACL-only retry.
            if command.opcode == op::SET_CONTROLLER_TO_HOST_FLOW_CONTROL
                && command.packet[3] == 0x03
            {
                controller.command_complete(
                    &mut stack,
                    now,
                    command.opcode,
                    &[Status::COMMAND_DISALLOWED.raw()],
                );
            } else {
                controller.complete_default(&mut stack, now, &command);
            }
            commands.push(command);
        }
    }

    assert!(
        ready,
        "the ACL-only fallback should let initialization finish"
    );
    let flow_control: Vec<u8> = commands
        .iter()
        .filter(|command| command.opcode == op::SET_CONTROLLER_TO_HOST_FLOW_CONTROL)
        .map(|command| command.packet[3])
        .collect();
    assert_eq!(
        flow_control,
        vec![0x03, 0x01],
        "the combined value is retried as ACL-only"
    );

    let host_buffers = commands
        .iter()
        .find(|command| command.opcode == op::HOST_BUFFER_SIZE)
        .expect("Host Buffer Size should be sent");
    assert_eq!(
        &host_buffers.packet[3..],
        &[0x00, 0x04, 60, 0x08, 0x00, 0x00, 0x00],
        "the fallback advertises zero synchronous buffers"
    );
    assert!(
        commands
            .iter()
            .all(|command| command.opcode != op::WRITE_SYNCHRONOUS_FLOW_CONTROL_ENABLE),
        "synchronous flow control reporting stays off after the fallback"
    );
}

#[test]
fn sco_routing_is_not_sent_to_other_manufacturers() {
    let now = Instant::from_micros(0);
    let config = HostConfig {
        sco_over_hci: true,
        ..HostConfig::default()
    };
    let mut stack = DefaultHost::new(config);
    let mut controller = FakeController::default();
    // Ericsson, not a controller with the Broadcom SCO routing command.
    controller.local_version[4] = 0x01;
    controller.local_version[5] = 0x00;

    stack.init(now);
    let outcome = controller.run_until_ready(&mut stack, now).unwrap();

    assert!(
        outcome
            .commands
            .iter()
            .all(|command| command.opcode != op::WRITE_SCO_PCM_INT_PARAM),
        "the vendor routing command is Broadcom-specific"
    );
}

#[test]
fn local_name_command_carries_config() {
    let now = Instant::from_micros(0);
    let mut config = HostConfig::default();
    config.local_name.clear();
    config.local_name.push_str("test-device").unwrap();

    let mut stack = DefaultHost::new(config);
    let controller = FakeController::default();

    stack.init(now);
    let outcome = controller.run_until_ready(&mut stack, now).unwrap();
    let write_name = outcome
        .commands
        .iter()
        .find(|command| command.opcode == op::WRITE_LOCAL_NAME)
        .expect("Write Local Name should be sent");

    assert_eq!(write_name.packet[0..2], [0x13, 0x0c]);
    assert_eq!(usize::from(write_name.packet[2]), 248);
    assert_eq!(&write_name.packet[3..14], b"test-device");
    assert!(write_name.packet[14..].iter().all(|byte| *byte == 0));
}
