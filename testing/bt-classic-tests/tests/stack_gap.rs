mod support;

use bt_classic_core::{
    ConfigKind, DefaultHost, Event, HostConfig, InquiryAccessCode, InquiryParams, ScanEnable,
};
use bt_core::{
    BdAddr, ClassOfDevice, ConnHandle, DisconnectReason, Duration, EIR_NAME_COMPLETE,
    EIR_NAME_SHORT, Eir, Error, HostRejectReason, Instant, MAX_EIR_LEN, Role, Status,
    hci::codes::op,
};
use support::{
    fake_controller::{FakeController, InquiryRecord},
    stack::{complete_link_info, initialized, initialized_with},
};

const PEER: BdAddr = BdAddr::new([0x99, 0x88, 0x77, 0x66, 0x55, 0x44]);
const COD: ClassOfDevice = ClassOfDevice::new(0x0024_0404);

#[test]
fn inquiry_discovers_devices_and_parses_eir() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);

    stack
        .start_inquiry(
            now,
            InquiryParams {
                lap: InquiryAccessCode::GIAC,
                duration: Duration::from_secs(10),
                max_responses: 0,
            },
        )
        .unwrap();

    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].opcode, op::INQUIRY);
    controller.command_status(&mut stack, now, op::INQUIRY, Status::SUCCESS);

    controller.inquiry_result_with_rssi(&mut stack, now, PEER, 1, COD, 0x1234, -20);
    match stack.poll_event().unwrap() {
        Event::DeviceDiscovered(info) => {
            assert_eq!(info.addr, PEER);
            assert_eq!(info.class_of_device, COD);
            assert_eq!(info.rssi, Some(-20));
            assert_eq!(info.page_scan_repetition_mode, 1);
            assert_eq!(info.clock_offset, 0x1234);
            assert_eq!(info.name, None);
            assert!(info.eir.is_none());
        }
        other => panic!("expected DeviceDiscovered, got {other:?}"),
    }

    let mut eir = Vec::new();
    eir.extend_from_slice(&[0x02, 0x01, 0x06]); // Flags
    eir.extend_from_slice(&[0x03, 0x03, 0x01, 0x11]); // UUID16 0x1101
    eir.push(1 + 4);
    eir.push(0x09); // Complete local name
    eir.extend_from_slice(b"Peer");

    controller.extended_inquiry_result(&mut stack, now, PEER, 1, COD, 0x1234, -10, &eir);
    match stack.poll_event().unwrap() {
        Event::DeviceDiscovered(info) => {
            assert_eq!(info.addr, PEER);
            assert_eq!(info.rssi, Some(-10));
            assert_eq!(info.name, Some("Peer"));
            let eir = info.eir.unwrap();
            assert_eq!(eir.flags(), Some(0x06));
            assert_eq!(eir.local_name(), Some(&b"Peer"[..]));
            assert_eq!(eir.service_uuids16().collect::<Vec<_>>(), vec![0x1101]);
        }
        other => panic!("expected DeviceDiscovered, got {other:?}"),
    }

    controller.inquiry_complete(&mut stack, now, Status::SUCCESS);
    assert_eq!(
        stack.poll_event(),
        Some(Event::InquiryComplete {
            status: Status::SUCCESS
        })
    );

    let devices: Vec<_> = stack.devices().collect();
    assert_eq!(devices.len(), 1, "results must be deduplicated by address");
    assert_eq!(devices[0].addr, PEER);
    assert_eq!(devices[0].name, Some("Peer"));
    assert_eq!(devices[0].rssi, Some(-10));
    assert!(stack.poll_event().is_none());
}

#[test]
fn empty_eir_is_absent_and_a_plain_result_preserves_cached_eir() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);

    stack
        .start_inquiry(
            now,
            InquiryParams {
                lap: InquiryAccessCode::GIAC,
                duration: Duration::from_secs(10),
                max_responses: 0,
            },
        )
        .unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands[0].opcode, op::INQUIRY);
    controller.command_status(&mut stack, now, op::INQUIRY, Status::SUCCESS);

    // An EIR with records is cached and reported.
    let eir = [0x02, 0x01, 0x06]; // Flags
    controller.extended_inquiry_result(&mut stack, now, PEER, 1, COD, 0x1234, -10, &eir);
    match stack.poll_event().unwrap() {
        Event::DeviceDiscovered(info) => {
            assert_eq!(info.eir.unwrap().flags(), Some(0x06));
        }
        other => panic!("expected DeviceDiscovered, got {other:?}"),
    }

    // The controller's "EIR bit set but no EIR received" sentinel is all
    // zeros; it must not erase the previously cached EIR.
    controller.extended_inquiry_result(
        &mut stack,
        now,
        PEER,
        1,
        COD,
        0x1234,
        -10,
        &[0u8; MAX_EIR_LEN],
    );
    match stack.poll_event().unwrap() {
        Event::DeviceDiscovered(info) => {
            assert_eq!(
                info.eir.and_then(|eir| eir.flags()),
                Some(0x06),
                "all-zero EIR must preserve previously cached EIR"
            );
        }
        other => panic!("expected DeviceDiscovered, got {other:?}"),
    }

    // A plain `Inquiry Result` for the same device carries no EIR, so it must
    // keep the EIR cached from an earlier extended result.
    controller.extended_inquiry_result(&mut stack, now, PEER, 1, COD, 0x1234, -10, &eir);
    match stack.poll_event().unwrap() {
        Event::DeviceDiscovered(info) => assert!(info.eir.is_some()),
        other => panic!("expected DeviceDiscovered, got {other:?}"),
    }
    controller.inquiry_result(
        &mut stack,
        now,
        &[InquiryRecord {
            addr: PEER,
            page_scan_repetition_mode: 1,
            class_of_device: COD,
            clock_offset: 0x1234,
        }],
    );
    match stack.poll_event().unwrap() {
        Event::DeviceDiscovered(info) => {
            assert_eq!(info.eir.unwrap().flags(), Some(0x06));
        }
        other => panic!("expected DeviceDiscovered, got {other:?}"),
    }

    let device = stack
        .devices()
        .find(|info| info.addr == PEER)
        .expect("device should be cached");
    assert_eq!(device.eir.unwrap().flags(), Some(0x06));
}

#[test]
fn inquiry_result_reports_multiple_devices() {
    // A controller in the default standard inquiry mode reports devices
    // through a plain `Inquiry Result` event, which batches multiple records
    // and carries neither RSSI nor EIR data.
    const PEER_B: BdAddr = BdAddr::new([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
    const COD_B: ClassOfDevice = ClassOfDevice::new(0x000000);

    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);

    stack
        .start_inquiry(
            now,
            InquiryParams {
                lap: InquiryAccessCode::GIAC,
                duration: Duration::from_secs(10),
                max_responses: 0,
            },
        )
        .unwrap();

    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].opcode, op::INQUIRY);
    controller.command_status(&mut stack, now, op::INQUIRY, Status::SUCCESS);

    controller.inquiry_result(
        &mut stack,
        now,
        &[
            InquiryRecord {
                addr: PEER,
                page_scan_repetition_mode: 1,
                class_of_device: COD,
                clock_offset: 0x1234,
            },
            InquiryRecord {
                addr: PEER_B,
                page_scan_repetition_mode: 0,
                class_of_device: COD_B,
                clock_offset: 0x5678,
            },
        ],
    );

    match stack.poll_event().unwrap() {
        Event::DeviceDiscovered(info) => {
            assert_eq!(info.addr, PEER);
            assert_eq!(info.class_of_device, COD);
            assert_eq!(info.rssi, None);
            assert_eq!(info.page_scan_repetition_mode, 1);
            assert_eq!(info.clock_offset, 0x1234);
            assert_eq!(info.name, None);
            assert!(info.eir.is_none());
        }
        other => panic!("expected DeviceDiscovered, got {other:?}"),
    }

    match stack.poll_event().unwrap() {
        Event::DeviceDiscovered(info) => {
            assert_eq!(info.addr, PEER_B);
            assert_eq!(info.class_of_device, COD_B);
            assert_eq!(info.rssi, None);
            assert_eq!(info.page_scan_repetition_mode, 0);
            assert_eq!(info.clock_offset, 0x5678);
            assert_eq!(info.name, None);
            assert!(info.eir.is_none());
        }
        other => panic!("expected DeviceDiscovered, got {other:?}"),
    }

    controller.inquiry_complete(&mut stack, now, Status::SUCCESS);
    assert_eq!(
        stack.poll_event(),
        Some(Event::InquiryComplete {
            status: Status::SUCCESS
        })
    );

    let devices: Vec<_> = stack.devices().collect();
    assert_eq!(devices.len(), 2, "both records must be cached");
    assert!(stack.devices().any(|info| info.addr == PEER));
    assert!(stack.devices().any(|info| info.addr == PEER_B));
    assert!(stack.poll_event().is_none());
}

#[test]
fn remote_name_updates_the_device_cache() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);

    stack.remote_name(now, PEER).unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].opcode, op::REMOTE_NAME_REQUEST);
    controller.command_status(&mut stack, now, op::REMOTE_NAME_REQUEST, Status::SUCCESS);

    controller.remote_name_request_complete(&mut stack, now, Status::SUCCESS, PEER, b"Peer Device");
    match stack.poll_event().unwrap() {
        Event::RemoteName {
            addr,
            status,
            name,
            raw,
        } => {
            assert_eq!(addr, PEER);
            assert_eq!(status, Status::SUCCESS);
            assert_eq!(name, Some("Peer Device"));
            assert_eq!(raw, b"Peer Device");
        }
        other => panic!("expected RemoteName, got {other:?}"),
    }

    let device = stack
        .devices()
        .find(|info| info.addr == PEER)
        .expect("remote name should cache the device");
    assert_eq!(device.name, Some("Peer Device"));

    assert!(stack.remote_name(now, PEER).is_ok(), "event was consumed");
}

#[test]
fn shortened_eir_name_yields_to_a_remote_name_request() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);

    stack
        .start_inquiry(
            now,
            InquiryParams {
                lap: InquiryAccessCode::GIAC,
                duration: Duration::from_secs(10),
                max_responses: 0,
            },
        )
        .unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands[0].opcode, op::INQUIRY);
    controller.command_status(&mut stack, now, op::INQUIRY, Status::SUCCESS);

    // The peer only advertises a shortened name, so the cache must flag it as
    // needing a Remote Name Request.
    let mut shortened = Vec::new();
    shortened.extend_from_slice(&[0x04, EIR_NAME_SHORT, b'P', b'e', b'e']);
    controller.extended_inquiry_result(&mut stack, now, PEER, 1, COD, 0x1234, -10, &shortened);
    match stack.poll_event().unwrap() {
        Event::DeviceDiscovered(info) => {
            assert_eq!(info.name, Some("Pee"));
            assert!(info.name_is_shortened, "shortened EIR name must be flagged");
            assert!(!info.name_truncated, "cache did not truncate the name");
        }
        other => panic!("expected DeviceDiscovered, got {other:?}"),
    }

    stack.remote_name(now, PEER).unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands[0].opcode, op::REMOTE_NAME_REQUEST);
    controller.command_status(&mut stack, now, op::REMOTE_NAME_REQUEST, Status::SUCCESS);
    controller.remote_name_request_complete(&mut stack, now, Status::SUCCESS, PEER, b"Peer Device");
    match stack.poll_event().unwrap() {
        Event::RemoteName { addr, name, .. } => {
            assert_eq!(addr, PEER);
            assert_eq!(name, Some("Peer Device"));
        }
        other => panic!("expected RemoteName, got {other:?}"),
    }

    let device = stack
        .devices()
        .find(|info| info.addr == PEER)
        .expect("remote name should cache the device");
    assert_eq!(device.name, Some("Peer Device"));
    assert!(
        !device.name_is_shortened,
        "a full Remote Name Request result clears the shortened flag"
    );

    // A later inquiry result carrying the shortened name again must not
    // regress the authoritative full name.
    controller.extended_inquiry_result(&mut stack, now, PEER, 1, COD, 0x1234, -10, &shortened);
    match stack.poll_event().unwrap() {
        Event::DeviceDiscovered(info) => {
            assert_eq!(info.name, Some("Peer Device"));
            assert!(!info.name_is_shortened);
        }
        other => panic!("expected DeviceDiscovered, got {other:?}"),
    }

    // A zero-length complete-name tag carries no name and must not clear the
    // cached one either.
    let empty_complete = [0x01, EIR_NAME_COMPLETE];
    controller.extended_inquiry_result(&mut stack, now, PEER, 1, COD, 0x1234, -10, &empty_complete);
    match stack.poll_event().unwrap() {
        Event::DeviceDiscovered(info) => {
            assert_eq!(info.name, Some("Peer Device"));
            assert!(!info.name_is_shortened);
        }
        other => panic!("expected DeviceDiscovered, got {other:?}"),
    }
}

#[test]
fn outbound_connection_discovers_link_information_and_disconnects() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(1).unwrap();

    stack.connect(now, PEER).unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].opcode, op::CREATE_CONNECTION);
    controller.command_status(&mut stack, now, op::CREATE_CONNECTION, Status::SUCCESS);

    controller.connection_complete(&mut stack, now, Status::SUCCESS, handle, PEER, 0x01, false);
    assert_eq!(
        stack.poll_event(),
        Some(Event::Connected {
            handle,
            addr: PEER,
            role: Role::Central,
            encryption: Default::default(),
        })
    );

    complete_link_info(&mut stack, &controller, now, handle);

    let connection = stack.connection(handle).unwrap();
    assert_eq!(connection.addr, PEER);
    assert_eq!(connection.role, Role::Central);
    assert_eq!(
        connection.features.unwrap().page0,
        [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x19, 0x91]
    );
    assert_eq!(
        connection.version.unwrap().lmp_version,
        0x0b,
        "remote version should be cached"
    );
    assert_eq!(
        stack.peer_features(handle),
        Some([0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x19, 0x91])
    );
    assert_eq!(stack.connections().count(), 1);

    controller.role_change(&mut stack, now, Status::SUCCESS, PEER, Role::Peripheral);
    assert_eq!(
        stack.poll_event(),
        Some(Event::RoleChanged {
            handle,
            addr: PEER,
            role: Role::Peripheral,
            status: Status::SUCCESS,
        })
    );
    assert_eq!(stack.connection(handle).unwrap().role, Role::Peripheral);

    stack
        .disconnect(handle, DisconnectReason::REMOTE_USER_TERMINATED_CONNECTION)
        .unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].opcode, op::DISCONNECT);
    controller.command_status(&mut stack, now, op::DISCONNECT, Status::SUCCESS);

    controller.disconnection_complete(
        &mut stack,
        now,
        Status::SUCCESS,
        handle,
        Status::CONNECTION_TERMINATED_BY_LOCAL_HOST,
    );
    assert_eq!(
        stack.poll_event(),
        Some(Event::Disconnected {
            handle,
            addr: PEER,
            reason: Status::CONNECTION_TERMINATED_BY_LOCAL_HOST,
        })
    );
    assert_eq!(stack.connections().count(), 0);
    assert!(stack.connection(handle).is_none());
    assert!(stack.poll_event().is_none());
}

#[test]
fn failed_disconnect_keeps_the_link_unless_the_controller_lost_it() {
    // A `Disconnect` can fail for two very different reasons. `Unknown
    // Connection Identifier` means the link is already gone (the controller
    // dropped it without a `Disconnection Complete`), so the host must
    // resynchronize. Any other status means the link still exists: Intel
    // controllers answer a teardown race with `Invalid HCI Command Parameters`
    // and then reject `Create Connection` for that address with `Connection
    // Already Exists`, so dropping the link locally would lose the only handle
    // that can still tear it down.
    for (status, lost) in [
        (Status::UNKNOWN_CONNECTION_IDENTIFIER, true),
        (Status::INVALID_HCI_COMMAND_PARAMETERS, false),
    ] {
        let now = Instant::from_micros(0);
        let controller = FakeController::default();
        let mut stack = initialized(&controller, now);
        let handle = ConnHandle::new(1).unwrap();

        stack.connect(now, PEER).unwrap();
        let commands = controller.poll_commands(&mut stack);
        controller.command_status(&mut stack, now, commands[0].opcode, Status::SUCCESS);
        controller.connection_complete(&mut stack, now, Status::SUCCESS, handle, PEER, 0x01, false);
        assert!(matches!(
            stack.poll_event(),
            Some(Event::Connected { handle: h, .. }) if h == handle
        ));
        complete_link_info(&mut stack, &controller, now, handle);

        stack
            .disconnect(handle, DisconnectReason::REMOTE_USER_TERMINATED_CONNECTION)
            .unwrap();
        let commands = controller.poll_commands(&mut stack);
        assert_eq!(commands.len(), 1);
        assert_eq!(commands[0].opcode, op::DISCONNECT);
        controller.command_status(&mut stack, now, op::DISCONNECT, status);

        if lost {
            assert_eq!(
                stack.poll_event(),
                Some(Event::Disconnected {
                    handle,
                    addr: PEER,
                    reason: status,
                })
            );
            assert_eq!(stack.connections().count(), 0);
            assert!(stack.connection(handle).is_none());
            assert!(stack.poll_event().is_none());

            stack
                .connect(now, PEER)
                .expect("the lost link must not block a new page");
            let commands = controller.poll_commands(&mut stack);
            assert_eq!(commands.len(), 1);
            assert_eq!(commands[0].opcode, op::CREATE_CONNECTION);
        } else {
            // The link is still up, so there is no disconnect event and the
            // application may retry the teardown.
            assert!(stack.poll_event().is_none());
            assert_eq!(stack.connections().count(), 1);
            assert!(stack.connection(handle).is_some());
            stack
                .disconnect(handle, DisconnectReason::REMOTE_USER_TERMINATED_CONNECTION)
                .expect("a failed disconnect must be retryable");
            let commands = controller.poll_commands(&mut stack);
            assert_eq!(commands.len(), 1);
            assert_eq!(commands[0].opcode, op::DISCONNECT);
            controller.command_status(&mut stack, now, op::DISCONNECT, Status::SUCCESS);
            controller.disconnection_complete(
                &mut stack,
                now,
                Status::SUCCESS,
                handle,
                Status::CONNECTION_TERMINATED_BY_LOCAL_HOST,
            );
            assert_eq!(
                stack.poll_event(),
                Some(Event::Disconnected {
                    handle,
                    addr: PEER,
                    reason: Status::CONNECTION_TERMINATED_BY_LOCAL_HOST,
                })
            );
        }
    }
}

#[test]
fn disconnect_completion_timeout_releases_the_link() {
    // `Disconnect` completes through `Command Status` plus a separate
    // `Disconnection Complete` event. A controller that accepts the command but
    // never sends that event must not wedge the link forever (Vol 4 Part E
    // §4.4): the host bounds the wait with `disconnect_timeout` and reports the
    // loss so the application can reconnect.
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let timeout = Duration::from_millis(100);
    let mut stack = initialized_with(
        &controller,
        HostConfig {
            disconnect_timeout: timeout,
            ..HostConfig::default()
        },
        now,
    );
    let handle = ConnHandle::new(1).unwrap();

    stack.connect(now, PEER).unwrap();
    let commands = controller.poll_commands(&mut stack);
    controller.command_status(&mut stack, now, commands[0].opcode, Status::SUCCESS);
    controller.connection_complete(&mut stack, now, Status::SUCCESS, handle, PEER, 0x01, false);
    assert!(matches!(
        stack.poll_event(),
        Some(Event::Connected { handle: h, .. }) if h == handle
    ));
    complete_link_info(&mut stack, &controller, now, handle);

    stack
        .disconnect(handle, DisconnectReason::REMOTE_USER_TERMINATED_CONNECTION)
        .unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands[0].opcode, op::DISCONNECT);
    controller.command_status(&mut stack, now, op::DISCONNECT, Status::SUCCESS);

    // Once the controller accepts the command, the completion deadline is the
    // only active timer.
    assert_eq!(stack.next_deadline(), Some(now.wrapping_add(timeout)));

    // Just before the deadline the link is still pending.
    stack.handle_timeout(Instant::from_micros(99_999));
    assert!(stack.connection(handle).is_some());
    assert!(stack.poll_event().is_none());

    stack.handle_timeout(Instant::from_micros(100_000));
    assert_eq!(
        stack.poll_event(),
        Some(Event::Disconnected {
            handle,
            addr: PEER,
            reason: Status::HOST_TIMEOUT,
        })
    );
    assert!(stack.connection(handle).is_none());
    assert_eq!(stack.connections().count(), 0);
    assert!(stack.next_deadline().is_none());

    // The recovered link no longer blocks a new page.
    stack.connect(Instant::from_micros(100_000), PEER).unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands[0].opcode, op::CREATE_CONNECTION);
}

#[test]
fn connection_status_failure_is_reported() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);

    stack.connect(now, PEER).unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands[0].opcode, op::CREATE_CONNECTION);
    controller.command_status(&mut stack, now, op::CREATE_CONNECTION, Status::PAGE_TIMEOUT);

    assert_eq!(
        stack.poll_event(),
        Some(Event::ConnectionFailed {
            addr: PEER,
            status: Status::PAGE_TIMEOUT,
        })
    );
    assert_eq!(stack.connections().count(), 0);
    assert_eq!(stack.cancel_connect(PEER), Err(bt_core::Error::NotFound));
}

#[test]
fn connection_complete_failure_is_reported() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(1).unwrap();

    stack.connect(now, PEER).unwrap();
    let commands = controller.poll_commands(&mut stack);
    controller.command_status(&mut stack, now, commands[0].opcode, Status::SUCCESS);
    controller.connection_complete(
        &mut stack,
        now,
        Status::REJECTED_DUE_TO_LIMITED_RESOURCES,
        handle,
        PEER,
        0x01,
        false,
    );

    assert_eq!(
        stack.poll_event(),
        Some(Event::ConnectionFailed {
            addr: PEER,
            status: Status::REJECTED_DUE_TO_LIMITED_RESOURCES,
        })
    );
    assert_eq!(stack.connections().count(), 0);
}

#[test]
fn short_failed_connection_complete_is_reported() {
    // Vol 4 Part E §4.5.1 / Table 4.1: a failed Connection Complete may carry
    // only the status and the peer address. The host must still surface the
    // failure instead of treating the event as malformed.
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);

    stack.connect(now, PEER).unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands[0].opcode, op::CREATE_CONNECTION);
    controller.command_status(&mut stack, now, op::CREATE_CONNECTION, Status::SUCCESS);

    let mut params = Vec::with_capacity(7);
    params.push(Status::REJECTED_DUE_TO_LIMITED_RESOURCES.raw());
    params.extend_from_slice(&PEER.octets());
    controller.event(
        &mut stack,
        now,
        bt_core::hci::codes::event_code::CONNECTION_COMPLETE,
        &params,
    );

    assert_eq!(
        stack.poll_event(),
        Some(Event::ConnectionFailed {
            addr: PEER,
            status: Status::REJECTED_DUE_TO_LIMITED_RESOURCES,
        })
    );
    assert_eq!(stack.connections().count(), 0);
}

#[test]
fn cancel_connect_tolerates_a_late_completion() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(2).unwrap();

    stack.connect(now, PEER).unwrap();
    let commands = controller.poll_commands(&mut stack);
    controller.command_status(&mut stack, now, commands[0].opcode, Status::SUCCESS);

    stack.cancel_connect(PEER).unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands[0].opcode, op::CREATE_CONNECTION_CANCEL);
    controller.command_complete(&mut stack, now, op::CREATE_CONNECTION_CANCEL, &[0x00]);

    // The controller may still complete the connection.
    controller.connection_complete(&mut stack, now, Status::SUCCESS, handle, PEER, 0x01, false);
    assert_eq!(
        stack.poll_event(),
        Some(Event::Connected {
            handle,
            addr: PEER,
            role: Role::Central,
            encryption: Default::default(),
        })
    );

    complete_link_info(&mut stack, &controller, now, handle);
    stack
        .disconnect(handle, DisconnectReason::REMOTE_USER_TERMINATED_CONNECTION)
        .unwrap();
    let commands = controller.poll_commands(&mut stack);
    controller.command_status(&mut stack, now, commands[0].opcode, Status::SUCCESS);
    controller.disconnection_complete(
        &mut stack,
        now,
        Status::SUCCESS,
        handle,
        Status::CONNECTION_TERMINATED_BY_LOCAL_HOST,
    );
    let _ = stack.poll_event();
}

#[test]
fn inbound_connection_can_be_accepted() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = HostConfig {
        scan_enable: ScanEnable::Both,
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);
    let handle = ConnHandle::new(3).unwrap();

    controller.connection_request(&mut stack, now, PEER, COD, 0x01);
    assert_eq!(
        stack.poll_event(),
        Some(Event::ConnectionRequest {
            addr: PEER,
            cod: COD,
        })
    );

    stack.accept_connection(PEER, Role::Peripheral).unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].opcode, op::ACCEPT_CONNECTION_REQUEST);
    controller.command_status(
        &mut stack,
        now,
        op::ACCEPT_CONNECTION_REQUEST,
        Status::SUCCESS,
    );

    controller.connection_complete(&mut stack, now, Status::SUCCESS, handle, PEER, 0x01, false);
    assert_eq!(
        stack.poll_event(),
        Some(Event::Connected {
            handle,
            addr: PEER,
            role: Role::Peripheral,
            encryption: Default::default(),
        })
    );

    complete_link_info(&mut stack, &controller, now, handle);
    assert_eq!(stack.connection(handle).unwrap().role, Role::Peripheral);
}

#[test]
fn inbound_connection_can_be_rejected() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = HostConfig {
        scan_enable: ScanEnable::Both,
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);
    let handle = ConnHandle::new(4).unwrap();

    controller.connection_request(&mut stack, now, PEER, COD, 0x01);
    assert!(matches!(
        stack.poll_event(),
        Some(Event::ConnectionRequest { .. })
    ));

    stack
        .reject_connection(PEER, HostRejectReason::REJECTED_DUE_TO_LIMITED_RESOURCES)
        .unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands[0].opcode, op::REJECT_CONNECTION_REQUEST);
    controller.command_status(
        &mut stack,
        now,
        op::REJECT_CONNECTION_REQUEST,
        Status::SUCCESS,
    );

    controller.connection_complete(
        &mut stack,
        now,
        Status::REJECTED_DUE_TO_LIMITED_RESOURCES,
        handle,
        PEER,
        0x01,
        false,
    );
    assert!(stack.poll_event().is_none());
    assert_eq!(stack.connections().count(), 0);
    assert_eq!(
        stack.reject_connection(PEER, HostRejectReason::REJECTED_DUE_TO_LIMITED_RESOURCES),
        Err(bt_core::Error::NotFound)
    );
}

#[test]
fn inquiry_cancel_waits_for_completion_and_ignores_late_events() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);

    stack.start_inquiry(now, InquiryParams::default()).unwrap();
    let commands = controller.poll_commands(&mut stack);
    controller.command_status(&mut stack, now, commands[0].opcode, Status::SUCCESS);

    stack.cancel_inquiry().unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands[0].opcode, op::INQUIRY_CANCEL);
    controller.command_complete(&mut stack, now, op::INQUIRY_CANCEL, &[0x00]);

    // A successful cancel is complete on the command-complete event: the
    // controller will not send `Inquiry Complete` afterwards.
    assert_eq!(
        stack.poll_event(),
        Some(Event::InquiryComplete {
            status: Status::SUCCESS
        })
    );
    assert_eq!(stack.cancel_inquiry(), Err(bt_core::Error::NotFound));

    // Some controllers still send a late completion; it is ignored.
    controller.inquiry_complete(&mut stack, now, Status::SUCCESS);
    assert!(stack.poll_event().is_none(), "late completion is ignored");
}

#[test]
fn inquiry_cancel_failure_keeps_the_inquiry_open() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);

    stack.start_inquiry(now, InquiryParams::default()).unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands[0].opcode, op::INQUIRY);
    controller.command_status(&mut stack, now, op::INQUIRY, Status::SUCCESS);

    stack.cancel_inquiry().unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands[0].opcode, op::INQUIRY_CANCEL);
    controller.command_complete(
        &mut stack,
        now,
        op::INQUIRY_CANCEL,
        &[Status::COMMAND_DISALLOWED.raw()],
    );

    // The controller is still inquiring; its real completion ends the
    // procedure.
    assert!(stack.poll_event().is_none());
    controller.inquiry_complete(&mut stack, now, Status::SUCCESS);
    assert_eq!(
        stack.poll_event(),
        Some(Event::InquiryComplete {
            status: Status::SUCCESS,
        })
    );
}

#[test]
fn accepted_inbound_timeout_fails_locally_without_reject() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = HostConfig {
        scan_enable: ScanEnable::Both,
        connect_timeout: Duration::from_millis(100),
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);

    controller.connection_request(&mut stack, now, PEER, COD, 0x01);
    assert!(matches!(
        stack.poll_event(),
        Some(Event::ConnectionRequest { .. })
    ));
    stack.accept_connection(PEER, Role::Peripheral).unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands[0].opcode, op::ACCEPT_CONNECTION_REQUEST);
    controller.command_status(
        &mut stack,
        now,
        op::ACCEPT_CONNECTION_REQUEST,
        Status::SUCCESS,
    );

    let deadline = stack.next_deadline().expect("accepted connection deadline");
    stack.handle_timeout(deadline);

    assert_eq!(
        stack.poll_event(),
        Some(Event::ConnectionFailed {
            addr: PEER,
            status: Status::HOST_TIMEOUT,
        })
    );
    assert!(
        controller.poll_commands(&mut stack).is_empty(),
        "an accepted request must not be rejected on the wire"
    );
}

#[test]
fn encrypted_inbound_connection_queries_the_key_size() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = HostConfig {
        scan_enable: ScanEnable::Both,
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);
    let handle = ConnHandle::new(3).unwrap();

    controller.connection_request(&mut stack, now, PEER, COD, 0x01);
    let _ = stack.poll_event();
    stack.accept_connection(PEER, Role::Peripheral).unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands[0].opcode, op::ACCEPT_CONNECTION_REQUEST);
    controller.command_status(
        &mut stack,
        now,
        op::ACCEPT_CONNECTION_REQUEST,
        Status::SUCCESS,
    );

    controller.connection_complete(&mut stack, now, Status::SUCCESS, handle, PEER, 0x01, true);
    assert_eq!(
        stack.poll_event(),
        Some(Event::Connected {
            handle,
            addr: PEER,
            role: Role::Peripheral,
            encryption: bt_classic_core::hci::EncryptionEnabled::On,
        })
    );
    assert_eq!(stack.security(handle).unwrap().key_size, 0);

    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands[0].opcode, op::READ_ENCRYPTION_KEY_SIZE);
    controller.complete_default(&mut stack, now, &commands[0]);
    assert_eq!(stack.security(handle).unwrap().key_size, 16);
    assert!(matches!(
        stack.poll_event(),
        Some(Event::EncryptionChanged {
            key_size: Some(16),
            ..
        })
    ));

    complete_link_info(&mut stack, &controller, now, handle);
}

#[test]
fn connect_timeout_reports_failure_and_cancels_the_procedure() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = HostConfig {
        connect_timeout: Duration::from_millis(100),
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);

    stack.connect(now, PEER).unwrap();
    let commands = controller.poll_commands(&mut stack);
    controller.command_status(&mut stack, now, commands[0].opcode, Status::SUCCESS);

    let deadline = stack
        .next_deadline()
        .expect("connect timer should be armed");
    stack.handle_timeout(deadline);

    assert_eq!(
        stack.poll_event(),
        Some(Event::ConnectionFailed {
            addr: PEER,
            status: Status::HOST_TIMEOUT,
        })
    );

    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands[0].opcode, op::CREATE_CONNECTION_CANCEL);
    controller.command_complete(&mut stack, now, op::CREATE_CONNECTION_CANCEL, &[0x00]);
    assert_eq!(stack.connections().count(), 0);
}

#[test]
fn configuration_setters_queue_hci_commands() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);

    stack.set_local_name("new-name").unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands[0].opcode, op::WRITE_LOCAL_NAME);
    controller.complete_default(&mut stack, now, &commands[0]);

    stack.set_discoverable(true).unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands[0].opcode, op::WRITE_SCAN_ENABLE);
    assert_eq!(commands[0].packet[3], ScanEnable::Inquiry.to_hci());
    controller.complete_default(&mut stack, now, &commands[0]);

    stack.set_connectable(true).unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands[0].opcode, op::WRITE_SCAN_ENABLE);
    assert_eq!(commands[0].packet[3], ScanEnable::Both.to_hci());
    controller.complete_default(&mut stack, now, &commands[0]);

    stack.set_page_timeout(0x4000).unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands[0].opcode, op::WRITE_PAGE_TIMEOUT);
    controller.complete_default(&mut stack, now, &commands[0]);

    stack.set_connection_accept_timeout(0x2000).unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands[0].opcode, op::WRITE_CONNECTION_ACCEPT_TIMEOUT);
    controller.complete_default(&mut stack, now, &commands[0]);
}

#[test]
fn link_supervision_timeout_is_applied_to_new_links() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = HostConfig {
        link_supervision_timeout: Some(0x2000),
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);
    let handle = ConnHandle::new(0x0123).unwrap();

    stack.connect(now, PEER).unwrap();
    let commands = controller.poll_commands(&mut stack);
    controller.command_status(&mut stack, now, commands[0].opcode, Status::SUCCESS);
    controller.connection_complete(&mut stack, now, Status::SUCCESS, handle, PEER, 0x01, false);
    assert!(matches!(
        stack.poll_event(),
        Some(Event::Connected { handle: h, .. }) if h == handle
    ));

    // The setup-time role switch may change the role, so the host queries the
    // controller before writing the Central-only supervision timeout.
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].opcode, op::ROLE_DISCOVERY);
    controller.role_discovery_complete(&mut stack, now, handle, Role::Central);

    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].opcode, op::WRITE_LINK_SUPERVISION_TIMEOUT);
    assert_eq!(
        commands[0].packet,
        vec![0x37, 0x0c, 0x04, 0x23, 0x01, 0x00, 0x20],
        "the command carries the ACL handle and the configured timeout"
    );
    assert_eq!(stack.link_supervision_timeout(handle), None);
    controller.complete_default(&mut stack, now, &commands[0]);
    assert_eq!(stack.link_supervision_timeout(handle), Some(0x2000));

    complete_link_info(&mut stack, &controller, now, handle);
}

#[test]
fn link_supervision_timeout_can_change_for_an_established_link() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(3).unwrap();
    support::stack::establish_link(&mut stack, &controller, now, handle, PEER);

    stack.set_link_supervision_timeout(handle, 0x0c80).unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].opcode, op::WRITE_LINK_SUPERVISION_TIMEOUT);
    assert_eq!(
        commands[0].packet,
        vec![0x37, 0x0c, 0x04, 0x03, 0x00, 0x80, 0x0c]
    );
    assert_eq!(
        stack.link_supervision_timeout(handle),
        None,
        "the cached value must not move before the controller answers"
    );

    controller.complete_default(&mut stack, now, &commands[0]);
    assert_eq!(stack.link_supervision_timeout(handle), Some(0x0c80));
    assert_eq!(
        stack.poll_event(),
        Some(Event::ConfigChanged {
            kind: ConfigKind::LinkSupervisionTimeout,
            status: Status::SUCCESS,
        })
    );

    // A rejected command leaves the link in place and keeps the previously
    // confirmed timeout instead of the host pretending the link is gone.
    stack.set_link_supervision_timeout(handle, 0x2000).unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    controller.command_complete(&mut stack, now, op::WRITE_LINK_SUPERVISION_TIMEOUT, &[0x01]);
    assert!(stack.connection(handle).is_some());
    assert_eq!(stack.link_supervision_timeout(handle), Some(0x0c80));
    assert_eq!(
        stack.poll_event(),
        Some(Event::ConfigChanged {
            kind: ConfigKind::LinkSupervisionTimeout,
            status: Status::new(0x01),
        })
    );

    // The full HCI range is passed through; the controller rejects values
    // below its mandatory range instead of the host refusing them locally.
    stack.set_link_supervision_timeout(handle, 0x018f).unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(
        commands[0].packet,
        vec![0x37, 0x0c, 0x04, 0x03, 0x00, 0x8f, 0x01]
    );
    controller.command_complete(
        &mut stack,
        now,
        op::WRITE_LINK_SUPERVISION_TIMEOUT,
        &[Status::PARAMETER_OUT_OF_MANDATORY_RANGE.raw()],
    );
    assert_eq!(stack.link_supervision_timeout(handle), Some(0x0c80));
    assert_eq!(
        stack.poll_event(),
        Some(Event::ConfigChanged {
            kind: ConfigKind::LinkSupervisionTimeout,
            status: Status::PARAMETER_OUT_OF_MANDATORY_RANGE,
        })
    );
    // Zero means "no timeout" and is a legal command value.
    stack.set_link_supervision_timeout(handle, 0).unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(
        commands[0].packet,
        vec![0x37, 0x0c, 0x04, 0x03, 0x00, 0x00, 0x00]
    );
    let unknown = ConnHandle::new(4).unwrap();
    assert_eq!(
        stack.set_link_supervision_timeout(unknown, 0x2000),
        Err(Error::NotFound)
    );
}

#[test]
fn queued_link_supervision_timeout_is_dropped_with_the_link() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = HostConfig {
        link_supervision_timeout: Some(0x2000),
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);
    let handle = ConnHandle::new(5).unwrap();

    stack.connect(now, PEER).unwrap();
    let commands = controller.poll_commands(&mut stack);
    controller.command_status(&mut stack, now, commands[0].opcode, Status::SUCCESS);
    controller.connection_complete(&mut stack, now, Status::SUCCESS, handle, PEER, 0x01, false);

    // The link disappears before the queued supervision command is polled, so
    // the command (and the link-information queries behind it) must be
    // dropped instead of being sent for a handle the controller no longer has.
    controller.disconnection_complete(
        &mut stack,
        now,
        Status::SUCCESS,
        handle,
        Status::REMOTE_USER_TERMINATED_CONNECTION,
    );
    assert!(controller.poll_commands(&mut stack).is_empty());
}

#[test]
fn non_acl_completion_is_rejected_and_disconnected() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = initialized(&controller, now);
    let handle = ConnHandle::new(7).unwrap();

    stack.connect(now, PEER).unwrap();
    let commands = controller.poll_commands(&mut stack);
    controller.command_status(&mut stack, now, commands[0].opcode, Status::SUCCESS);

    controller.connection_complete(&mut stack, now, Status::SUCCESS, handle, PEER, 0x00, false);
    assert_eq!(
        stack.poll_event().expect("expected a connection failure"),
        Event::ConnectionFailed {
            addr: PEER,
            status: Status::UNSUPPORTED_FEATURE,
        }
    );

    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(
        commands[0].opcode,
        op::DISCONNECT,
        "the untracked link must still be disconnected"
    );
    assert_eq!(stack.connections().count(), 0);
}

#[test]
fn auto_accept_connects_without_an_application_request() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = HostConfig {
        scan_enable: ScanEnable::Both,
        auto_accept_connections: true,
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);
    let handle = ConnHandle::new(8).unwrap();

    controller.connection_request(&mut stack, now, PEER, COD, 0x01);
    assert!(
        stack.poll_event().is_none(),
        "auto-accept must not surface a request event"
    );

    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].opcode, op::ACCEPT_CONNECTION_REQUEST);
    controller.command_status(
        &mut stack,
        now,
        op::ACCEPT_CONNECTION_REQUEST,
        Status::SUCCESS,
    );

    controller.connection_complete(&mut stack, now, Status::SUCCESS, handle, PEER, 0x01, false);
    assert_eq!(
        stack.poll_event(),
        Some(Event::Connected {
            handle,
            addr: PEER,
            role: Role::Peripheral,
            encryption: Default::default(),
        })
    );

    complete_link_info(&mut stack, &controller, now, handle);
}

#[test]
fn auto_accept_uses_the_configured_role() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = HostConfig {
        scan_enable: ScanEnable::Both,
        auto_accept_connections: true,
        accept_role: Role::Central,
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);
    let handle = ConnHandle::new(9).unwrap();

    controller.connection_request(&mut stack, now, PEER, COD, 0x01);

    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].opcode, op::ACCEPT_CONNECTION_REQUEST);
    // The address precedes the requested role in the parameter list.
    assert_eq!(
        commands[0].packet[9], 0x00,
        "the accept command must request the configured role"
    );
    controller.command_status(
        &mut stack,
        now,
        op::ACCEPT_CONNECTION_REQUEST,
        Status::SUCCESS,
    );

    controller.connection_complete(&mut stack, now, Status::SUCCESS, handle, PEER, 0x01, false);
    assert_eq!(
        stack.poll_event(),
        Some(Event::Connected {
            handle,
            addr: PEER,
            role: Role::Central,
            encryption: Default::default(),
        })
    );

    complete_link_info(&mut stack, &controller, now, handle);
}

#[test]
fn not_initialized_requests_are_rejected() {
    let now = Instant::from_micros(0);
    let mut stack = DefaultHost::new(HostConfig::default());

    assert_eq!(
        stack.start_inquiry(now, InquiryParams::default()),
        Err(bt_core::Error::NotInitialized)
    );
    assert_eq!(
        stack.connect(now, PEER),
        Err(bt_core::Error::NotInitialized)
    );
    assert_eq!(
        stack.remote_name(now, PEER),
        Err(bt_core::Error::NotInitialized)
    );
    assert_eq!(
        stack.set_local_name("name"),
        Err(bt_core::Error::NotInitialized)
    );
}

#[test]
fn eir_is_exported_and_parses_through_the_public_api() {
    let eir = Eir::new(&[0x02, 0x01, 0x06]);
    assert_eq!(eir.flags(), Some(0x06));
}
