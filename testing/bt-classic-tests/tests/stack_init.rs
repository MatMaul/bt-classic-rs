mod support;

use bt_classic_core::{DefaultHost, Event, Host, HostConfig, ScanActivity, ScanType};
use bt_core::{
    BdAddr, ConnHandle, Error, Instant, PbFlag, Status, hci::codes::event_code, hci::codes::op,
};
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
            op::READ_LOCAL_SUPPORTED_COMMANDS,
            op::READ_LOCAL_EXTENDED_FEATURES,
            op::SET_EVENT_MASK,
            op::SET_EVENT_MASK_PAGE_2,
            op::WRITE_SIMPLE_PAIRING_MODE,
            op::WRITE_SECURE_CONNECTIONS_HOST_SUPPORT,
            op::WRITE_LOCAL_NAME,
            op::WRITE_CLASS_OF_DEVICE,
            op::WRITE_INQUIRY_MODE,
            op::WRITE_PAGE_TIMEOUT,
            op::WRITE_CONNECTION_ACCEPT_TIMEOUT,
            op::HOST_BUFFER_SIZE,
            op::WRITE_SCAN_ENABLE,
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
fn rejected_host_buffer_size_after_enabling_flow_control_fails_init() {
    let now = Instant::from_micros(0);
    let config = HostConfig {
        controller_to_host_flow_control: true,
        ..HostConfig::default()
    };
    let mut stack = DefaultHost::new(config);
    let mut controller = FakeController::default();
    controller.set_status(op::HOST_BUFFER_SIZE, Status::COMMAND_DISALLOWED.raw());

    stack.init(now);
    let error = controller
        .run_until_ready(&mut stack, now)
        .expect_err("Host Buffer Size cannot be rejected once flow control is enabled");
    assert!(error.contains("HostBufferSize"), "{error}");
    assert!(!stack.is_initialized());
    assert!(matches!(
        stack.init_stage(),
        Some(bt_classic_core::InitStage::HostBufferSize)
    ));
}

#[test]
fn read_local_extended_features_mismatched_page_does_not_fail_init() {
    let now = Instant::from_micros(0);
    let mut stack = DefaultHost::new(HostConfig::default());
    let mut controller = FakeController::default();
    // A controller that clamps page 2 to page 1 and returns success.
    controller.max_feature_page = 1;
    stack.init(now);

    let mut commands = Vec::new();
    let mut ready = false;
    for _ in 0..64 {
        let polled = controller.poll_commands(&mut stack);
        if polled.is_empty() {
            while let Some(event) = stack.poll_event() {
                if matches!(event, Event::Ready { .. }) {
                    ready = true;
                }
            }
            break;
        }
        for command in polled {
            if command.opcode == op::READ_LOCAL_EXTENDED_FEATURES {
                controller.command_complete(
                    &mut stack,
                    now,
                    command.opcode,
                    &[Status::SUCCESS.raw(), 1, 1, 0, 0, 0, 0, 0, 0, 0, 0],
                );
            } else {
                controller.complete_default(&mut stack, now, &command);
            }
            commands.push(command);
        }
    }

    assert!(
        ready,
        "a mismatched optional feature page must not fail init"
    );
    assert_eq!(stack.local_feature_page(2), None);
}

#[test]
fn initialization_writes_configured_scan_parameters() {
    let now = Instant::from_micros(0);
    let mut stack = DefaultHost::new(HostConfig {
        inquiry_scan_activity: Some(ScanActivity::new(0x0800, 0x0012).unwrap()),
        page_scan_activity: Some(ScanActivity::new(0x0400, 0x0012).unwrap()),
        inquiry_scan_type: Some(ScanType::Interlaced),
        page_scan_type: Some(ScanType::Interlaced),
        ..HostConfig::default()
    });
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
    let scan_start = opcodes
        .iter()
        .position(|opcode| *opcode == op::WRITE_INQUIRY_SCAN_ACTIVITY)
        .expect("inquiry scan activity written");
    assert_eq!(
        &opcodes[scan_start..=scan_start + 3],
        &[
            op::WRITE_INQUIRY_SCAN_ACTIVITY,
            op::WRITE_INQUIRY_SCAN_TYPE,
            op::WRITE_PAGE_SCAN_ACTIVITY,
            op::WRITE_PAGE_SCAN_TYPE,
        ]
    );
    assert_eq!(
        opcodes.last().copied(),
        Some(op::WRITE_SCAN_ENABLE),
        "scan enable must be the last initialization stage"
    );
}

#[test]
fn initialization_skips_stages_absent_from_supported_commands() {
    let now = Instant::from_micros(0);
    let mut stack = DefaultHost::new(HostConfig::default());
    let mut controller = FakeController::default();
    // Host Buffer Size is octet 10, bit 6 (bit 86 in Supported_Commands).
    controller.supported_commands[10] &= !(1 << 6);

    stack.init(now);
    let outcome = controller
        .run_until_ready(&mut stack, now)
        .expect("initialization should succeed");

    assert!(stack.is_initialized());
    assert!(
        outcome
            .commands
            .iter()
            .all(|command| command.opcode != op::HOST_BUFFER_SIZE),
        "an optional stage absent from Supported_Commands must be skipped"
    );
}

#[test]
fn secure_connections_is_gated_on_feature_bit_136() {
    let now = Instant::from_micros(0);
    let mut stack = DefaultHost::new(HostConfig::default());
    let mut controller = FakeController::default();
    // Page 2 reports no Secure Connections (Controller Support).
    controller.local_extended_features = [0; 8];

    stack.init(now);
    let outcome = controller.run_until_ready(&mut stack, now).unwrap();

    assert!(!stack.local_feature(136));
    assert!(stack.local_feature_page(2).is_some());
    assert!(
        outcome
            .commands
            .iter()
            .all(|command| command.opcode != op::WRITE_SECURE_CONNECTIONS_HOST_SUPPORT),
        "Secure Connections host support must follow feature bit 136"
    );
    assert!(stack.is_initialized());
}

#[test]
fn initialization_skips_simple_pairing_mode_without_the_controller_feature() {
    let now = Instant::from_micros(0);
    let mut stack = DefaultHost::new(HostConfig::default());
    let mut controller = FakeController::default();
    // Page 0 bit 51: Secure Simple Pairing (Controller Support).
    controller.local_features[6] &= !0x08;

    stack.init(now);
    let outcome = controller.run_until_ready(&mut stack, now).unwrap();

    assert!(
        outcome
            .commands
            .iter()
            .all(|command| command.opcode != op::WRITE_SIMPLE_PAIRING_MODE),
        "SSP must be gated on the controller feature bit, not the LMP version"
    );
    // Secure Connections is still enabled because the controller reports
    // feature bit 136 on page 2.
    assert!(
        outcome
            .commands
            .iter()
            .any(|command| command.opcode == op::WRITE_SECURE_CONNECTIONS_HOST_SUPPORT)
    );
    assert!(stack.is_initialized());
}

#[test]
fn flow_control_and_host_buffers_omit_sco_when_not_routed_over_hci() {
    let now = Instant::from_micros(0);
    let config = HostConfig {
        controller_to_host_flow_control: true,
        host_acl_mtu: 512,
        host_sco_mtu: 40,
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
    let [slots_lo, slots_hi] = (DefaultHost::CONNECTION_CAPACITY as u16).to_le_bytes();
    assert_eq!(
        &host_buffers.packet[3..],
        &[0x00, 0x04, 60, 0x08, 0x00, slots_lo, slots_hi],
        "the total synchronous RX capacity (one slot per DefaultHost connection) is advertised when SCO is over HCI"
    );

    let flow_control = outcome
        .commands
        .iter()
        .find(|command| command.opcode == op::WRITE_SYNCHRONOUS_FLOW_CONTROL_ENABLE)
        .expect("synchronous flow control reporting should be enabled");
    assert_eq!(flow_control.packet, [0x2f, 0x0c, 0x01, 0x01]);
}

#[test]
fn controller_without_sco_over_hci_omits_synchronous_flow_control() {
    let now = Instant::from_micros(0);
    let config = HostConfig {
        controller_to_host_flow_control: true,
        sco_over_hci: true,
        ..HostConfig::default()
    };
    let mut stack = DefaultHost::new(config);
    let mut controller = FakeController::default();
    controller.sco_packets = 0;
    controller.sco_mtu = 60;

    stack.init(now);
    let outcome = controller
        .run_until_ready(&mut stack, now)
        .expect("the controller still initializes for ACL");

    assert!(!stack.controller_supports_sco_over_hci());
    assert_eq!(stack.controller_sco_packets(), 0);
    assert_eq!(stack.controller_sco_mtu(), 0);
    let flow_control = outcome
        .commands
        .iter()
        .find(|command| command.opcode == op::SET_CONTROLLER_TO_HOST_FLOW_CONTROL)
        .expect("controller-to-host flow control should be enabled for ACL");
    assert_eq!(
        &flow_control.packet[3..],
        &[0x01],
        "synchronous controller-to-host flow control must not be requested"
    );
    let host_buffers = outcome
        .commands
        .iter()
        .find(|command| command.opcode == op::HOST_BUFFER_SIZE)
        .expect("Host Buffer Size should be sent");
    assert_eq!(
        u16::from_le_bytes([host_buffers.packet[8], host_buffers.packet[9]]),
        0,
        "the host must advertise that it does not support SCO over HCI"
    );
    assert!(
        outcome
            .commands
            .iter()
            .all(|command| command.opcode != op::WRITE_SYNCHRONOUS_FLOW_CONTROL_ENABLE),
        "synchronous flow control is not enabled without controller SCO support"
    );
    assert!(
        outcome
            .commands
            .iter()
            .all(|command| command.opcode != op::WRITE_SCO_PCM_INT_PARAM),
        "SCO routing is not configured without controller SCO support"
    );
}

#[test]
fn rejected_synchronous_flow_control_reports_reduced_capability() {
    let now = Instant::from_micros(0);
    let config = HostConfig {
        controller_to_host_flow_control: true,
        sco_over_hci: true,
        ..HostConfig::default()
    };
    let mut stack = DefaultHost::new(config);
    let mut controller = FakeController::default();
    controller.set_status(
        op::WRITE_SYNCHRONOUS_FLOW_CONTROL_ENABLE,
        Status::COMMAND_DISALLOWED.raw(),
    );

    stack.init(now);
    controller
        .run_until_ready(&mut stack, now)
        .expect("a rejected optional stage still reaches Ready");

    assert!(
        stack.sco_controller_to_host_flow_control(),
        "the combined Set Controller To Host Flow Control value was accepted"
    );
    assert!(
        !stack.sco_host_to_controller_flow_control(),
        "a rejected Write Synchronous Flow Control Enable keeps the credit budget fixed"
    );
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
        "the fallback advertises zero synchronous inbound buffers"
    );
    assert!(
        commands
            .iter()
            .any(|command| command.opcode == op::WRITE_SYNCHRONOUS_FLOW_CONTROL_ENABLE),
        "host-to-controller synchronous completions stay enabled after the \
         controller-to-host fallback"
    );
    assert!(
        stack.sco_host_to_controller_flow_control(),
        "the host still receives synchronous completions for packets it sends"
    );
    assert!(
        !stack.sco_controller_to_host_flow_control(),
        "the controller-to-host synchronous direction fell back to off"
    );
}

#[test]
fn synchronous_flow_control_is_enabled_without_controller_to_host_flow_control() {
    let now = Instant::from_micros(0);
    let config = HostConfig {
        controller_to_host_flow_control: false,
        sco_over_hci: true,
        ..HostConfig::default()
    };
    let mut stack = DefaultHost::new(config);
    let controller = FakeController::default();

    stack.init(now);
    let outcome = controller.run_until_ready(&mut stack, now).unwrap();

    let command = outcome
        .commands
        .iter()
        .find(|command| command.opcode == op::WRITE_SYNCHRONOUS_FLOW_CONTROL_ENABLE)
        .expect("host-to-controller synchronous completions must be enabled");
    assert_eq!(command.packet, [0x2f, 0x0c, 0x01, 0x01]);
    assert!(
        stack.sco_host_to_controller_flow_control(),
        "the controller replenishes the host-to-controller SCO credit"
    );
    assert!(
        !stack.sco_controller_to_host_flow_control(),
        "controller-to-host flow control was not requested"
    );
    assert!(
        outcome
            .commands
            .iter()
            .all(|command| command.opcode != op::SET_CONTROLLER_TO_HOST_FLOW_CONTROL),
        "controller-to-host flow control is disabled"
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

/// Drives the initialization sequence for a host with custom const capacities.
///
/// [`FakeController`] is bound to [`DefaultHost`], so this small harness answers
/// the same commands with a fixed controller descriptor. It returns every
/// command sent, with its encoded parameters.
fn init_custom<const ACL_MTU: usize, const SCO_MTU: usize>(
    stack: &mut Host<1, 2, ACL_MTU, 672, 8, SCO_MTU>,
    controller_acl_mtu: u16,
    controller_sco_mtu: u8,
    now: Instant,
) -> Vec<(u16, Vec<u8>)> {
    stack.init(now);
    let mut sent = Vec::new();
    loop {
        let Some(command) = stack.poll_command() else {
            let mut ready = false;
            while let Some(event) = stack.poll_event() {
                if matches!(event, Event::Ready { .. }) {
                    ready = true;
                }
            }
            assert!(ready, "initialization did not reach Ready");
            return sent;
        };

        let mut buffer = [0u8; 259];
        let len = command
            .encode(&mut buffer)
            .expect("command buffer too small");
        sent.push((command.opcode(), buffer[3..len].to_vec()));

        let mut params = vec![Status::SUCCESS.raw()];
        match command.opcode() {
            op::READ_LOCAL_VERSION_INFORMATION => {
                params.extend_from_slice(&[0x0b, 0x00, 0x00, 0x0b, 0x0f, 0x00, 0x00, 0x00]);
            }
            op::READ_BD_ADDR => params.extend_from_slice(&[0x66, 0x55, 0x44, 0x33, 0x22, 0x11]),
            op::READ_BUFFER_SIZE => {
                params.extend_from_slice(&controller_acl_mtu.to_le_bytes());
                params.push(controller_sco_mtu);
                params.extend_from_slice(&8u16.to_le_bytes());
                params.extend_from_slice(&4u16.to_le_bytes());
            }
            op::READ_LOCAL_SUPPORTED_FEATURES => params.extend_from_slice(&[0xff; 8]),
            op::READ_LOCAL_SUPPORTED_COMMANDS => params.extend_from_slice(&[0xff; 64]),
            op::READ_LOCAL_EXTENDED_FEATURES => {
                params.extend_from_slice(&[0x02, 0x02]);
                params.extend_from_slice(&[0xff; 8]);
            }
            _ => {}
        }
        let mut event = Vec::new();
        event.push(1); // Num_HCI_Command_Packets
        event.extend_from_slice(&command.opcode().to_le_bytes());
        event.extend_from_slice(&params);
        stack
            .handle_hci_event(now, event_code::COMMAND_COMPLETE, &event)
            .expect("command complete event should parse");
    }
}

#[test]
fn host_buffer_size_clamps_to_the_const_capacities() {
    let now = Instant::from_micros(0);
    // `ACL_MTU = 512` and `SCO_MTU = 32`, while the config keeps the larger
    // defaults (`host_acl_mtu = 1024`, `host_sco_mtu = 64`) and the controller
    // reports even larger limits.
    let mut stack: Host<1, 2, 512, 672, 8, 32> = Host::new(HostConfig::default());
    let sent = init_custom(&mut stack, 1024, 60, now);

    let buffers = sent
        .iter()
        .find(|(opcode, _)| *opcode == op::HOST_BUFFER_SIZE)
        .map(|(_, params)| params)
        .expect("Host Buffer Size is sent even without controller-to-host flow control");

    // ACL length 0x0200 = 512, SCO length 32, and effectively unlimited packet
    // counts because no completions are returned without flow control.
    assert_eq!(buffers, &[0x00, 0x02, 32, 0xFF, 0xFF, 0x00, 0x00]);
}

#[test]
fn maximal_inbound_acl_packet_is_accepted() {
    let now = Instant::from_micros(0);
    let mut stack: Host<1, 2, 512, 672, 8, 32> = Host::new(HostConfig::default());
    let sent = init_custom(&mut stack, 1024, 60, now);
    let acl_len = {
        let params = sent
            .iter()
            .find(|(opcode, _)| *opcode == op::HOST_BUFFER_SIZE)
            .map(|(_, params)| params)
            .expect("Host Buffer Size should be sent");
        u16::from_le_bytes([params[0], params[1]])
    };
    assert_eq!(acl_len, 512);

    // Register an ACL link so the inbound payload reaches L2CAP reassembly.
    let handle = ConnHandle::new(1).unwrap();
    // A pending outbound procedure is required before a successful
    // `Connection Complete` is accepted; the peer must not be the local
    // address read during initialization.
    let peer = BdAddr::new([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
    stack
        .connect(now, peer)
        .expect("queue an outbound connection");
    let mut params = vec![Status::SUCCESS.raw()];
    params.extend_from_slice(&handle.raw().to_le_bytes());
    params.extend_from_slice(&peer.octets());
    params.push(0x01);
    params.push(0x00);
    stack
        .handle_hci_event(now, event_code::CONNECTION_COMPLETE, &params)
        .expect("connection complete event should parse");
    while stack.poll_event().is_some() {}

    // A complete ACL payload of exactly the advertised length is accepted. The
    // unknown dynamic CID is discarded, but the size gate is the boundary under
    // test.
    let mut payload = vec![0u8; usize::from(acl_len)];
    payload[0..2].copy_from_slice(&(acl_len - 4).to_le_bytes());
    payload[2..4].copy_from_slice(&0x0040u16.to_le_bytes());
    assert!(
        stack
            .handle_acl_data(now, handle, PbFlag::Complete, &payload)
            .is_ok(),
        "an ACL packet at the advertised length must be accepted"
    );

    // One octet more is rejected as `BufferTooSmall`, which is exactly why the
    // advertisement must not exceed `ACL_MTU`.
    let mut oversized = vec![0u8; usize::from(acl_len) + 1];
    oversized[..4].copy_from_slice(&payload[..4]);
    assert_eq!(
        stack.handle_acl_data(now, handle, PbFlag::Complete, &oversized),
        Err(Error::BufferTooSmall)
    );
}

#[test]
fn maximal_inbound_sco_packet_is_accepted() {
    let now = Instant::from_micros(0);
    let mut stack: Host<1, 2, 512, 672, 8, 32> = Host::new(HostConfig {
        sco_over_hci: true,
        ..HostConfig::default()
    });
    let sent = init_custom(&mut stack, 1024, 60, now);

    let sco_len = {
        let params = sent
            .iter()
            .find(|(opcode, _)| *opcode == op::HOST_BUFFER_SIZE)
            .map(|(_, params)| params)
            .expect("Host Buffer Size should be sent");
        assert_eq!(params[2], 32, "SCO length is clamped to SCO_MTU");
        params[2]
    };

    // The size gate runs before the link lookup, so an unknown handle is enough
    // to show that a payload at the advertised length is not rejected.
    let handle = ConnHandle::new(2).unwrap();
    let header = bt_classic_core::ScoHeader::new(
        handle,
        bt_classic_core::PacketStatusFlag::CorrectlyReceived,
    );
    assert!(
        stack
            .handle_sco_data(now, header, &vec![0u8; usize::from(sco_len)])
            .is_ok()
    );
    let errors_before = stack.sco_protocol_errors();
    assert!(
        stack
            .handle_sco_data(now, header, &vec![0u8; usize::from(sco_len) + 1])
            .is_ok(),
        "an oversized inbound packet is dropped, not a fatal transport error"
    );
    assert_eq!(stack.sco_protocol_errors(), errors_before + 1);
}
