//! Synchronous audio transport tests driven through the scripted controller.

mod support;

use bt_classic_core::{
    DefaultHost, EscoParams, Event, HostConfig, PacketStatusFlag, RetransmissionEffort, ScoHeader,
    ScoLinkType, ScoParams, VoiceSetting, hci::EncryptionEnabled,
};
use bt_core::{
    BdAddr, ConnHandle, Duration, Error, HostRejectReason, Instant, Status, hci::codes::event_code,
    hci::codes::op,
};
use support::fake_controller::FakeController;
use support::stack::{
    PEER_A, PEER_B, establish_link, initialized, initialized_with, service_sco_commands,
};

const ACL_HANDLE: u16 = 1;
const SCO_HANDLE: u16 = 2;
const ACL_HANDLE_B: u16 = 3;
const SCO_HANDLE_B: u16 = 4;

fn acl_handle() -> ConnHandle {
    ConnHandle::new(ACL_HANDLE).unwrap()
}

fn sco_handle() -> ConnHandle {
    ConnHandle::new(SCO_HANDLE).unwrap()
}

fn acl_handle_b() -> ConnHandle {
    ConnHandle::new(ACL_HANDLE_B).unwrap()
}

fn sco_handle_b() -> ConnHandle {
    ConnHandle::new(SCO_HANDLE_B).unwrap()
}

fn connected(controller: &FakeController, now: Instant) -> DefaultHost {
    let mut stack = initialized(controller, now);
    establish_link(&mut stack, controller, now, acl_handle(), PEER_A);
    stack
}

fn establish_sco(
    stack: &mut DefaultHost,
    controller: &FakeController,
    now: Instant,
    params: ScoParams,
) {
    establish_sco_on_acl(
        stack,
        controller,
        now,
        acl_handle(),
        sco_handle(),
        PEER_A,
        params,
    );
}

/// Establishes a synchronous link on a specific ACL handle and peer.
#[allow(clippy::too_many_arguments)]
fn establish_sco_on_acl(
    stack: &mut DefaultHost,
    controller: &FakeController,
    now: Instant,
    acl: ConnHandle,
    sco: ConnHandle,
    peer: BdAddr,
    params: ScoParams,
) {
    stack.setup_sco(now, acl, params).unwrap();

    let commands = controller.poll_commands(stack);
    assert_eq!(commands.len(), 1, "expected one synchronous setup command");
    assert_eq!(
        commands[0].opcode,
        if params.esco.is_some() {
            op::ENHANCED_SETUP_SYNCHRONOUS_CONNECTION
        } else {
            op::SETUP_SYNCHRONOUS_CONNECTION
        }
    );
    if let Some(esco) = params.esco {
        // Core v5.4 Vol 4 Part E 7.1.45: 59 parameter octets, with Packet_Type
        // between Max_Latency and Retransmission_Effort.
        assert_eq!(commands[0].packet[2], 59, "enhanced setup parameter length");
        assert_eq!(commands[0].packet.len(), 62, "enhanced setup packet length");
        // The 2-octet handle occupies 3..5, so the 55-octet eSCO block starts
        // at 5 and its 51st/52nd fields are the transport unit sizes. The data
        // path is HCI, so Vol 4 Part E 7.1.45 requires both to be zero.
        assert_eq!(
            &commands[0].packet[3..5],
            &acl.raw().to_le_bytes(),
            "connection handle"
        );
        assert_eq!(
            &commands[0].packet[55..57],
            &[0x00, 0x00],
            "HCI transport unit sizes"
        );
        let packet_type = u16::from_le_bytes([commands[0].packet[59], commands[0].packet[60]]);
        assert_eq!(
            packet_type, params.packet_type,
            "enhanced setup packet type"
        );
        assert_eq!(
            commands[0].packet[61],
            esco.retransmission_effort.to_hci(),
            "enhanced setup retransmission effort"
        );
    }
    controller.command_status(stack, now, commands[0].opcode, Status::SUCCESS);

    controller.synchronous_connection_complete(
        stack,
        now,
        Status::SUCCESS,
        sco,
        peer,
        params.link_type.to_hci(),
        0x0c,
        0x04,
        60,
        60,
        0x02,
    );

    let mut connected = false;
    while let Some(event) = stack.poll_event() {
        if let Event::ScoConnected { handle, .. } = event {
            assert_eq!(handle, sco);
            connected = true;
        }
    }
    assert!(connected, "expected an ScoConnected event");
}

/// Moves the established ACL link to the requested encryption mode without
/// leaving any pending host-side procedure or event behind.
fn set_encryption(
    stack: &mut DefaultHost,
    controller: &FakeController,
    now: Instant,
    encryption: EncryptionEnabled,
) {
    // A v2 event with a usable key size also suppresses the follow-up
    // `Read Encryption Key Size` command, so the next `poll_commands` only
    // sees the command under test.
    controller.encryption_change_v2(stack, now, Status::SUCCESS, acl_handle(), encryption, 16);
    while stack.poll_event().is_some() {}
}

#[test]
fn read_buffer_size_retains_sco_limits() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let stack = initialized(&controller, now);

    assert_eq!(stack.controller_sco_mtu(), controller.sco_mtu);
    assert_eq!(stack.controller_sco_packets(), controller.sco_packets);
    assert!(stack.controller_supports_sco_over_hci());
    assert_eq!(stack.outstanding_sco_packets(), 0);
    assert_eq!(stack.max_sco_packet(), usize::from(controller.sco_mtu));
    assert_eq!(stack.sco_connections().count(), 0);
}

#[test]
fn controller_without_sco_over_hci_refuses_synchronous_links() {
    let now = Instant::from_micros(0);
    // `Total_Num_Synchronous_Data_Packets == 0` means the controller does not
    // support SCO or eSCO over HCI, and the reported length is ignored (Vol 4
    // Part E §7.4.5).
    let mut controller = FakeController::default();
    controller.sco_packets = 0;
    controller.sco_mtu = 60;
    let config = HostConfig {
        controller_to_host_flow_control: true,
        sco_over_hci: true,
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);
    assert!(!stack.controller_supports_sco_over_hci());
    assert_eq!(stack.controller_sco_packets(), 0);
    assert_eq!(stack.controller_sco_mtu(), 0);
    assert_eq!(stack.max_sco_packet(), 0);

    establish_link(&mut stack, &controller, now, acl_handle(), PEER_A);
    assert_eq!(
        stack.setup_sco(now, acl_handle(), ScoParams::default()),
        Err(Error::Unsupported)
    );
    assert!(controller.poll_commands(&mut stack).is_empty());

    stack.set_sco_acceptance(true);
    controller.connection_request(
        &mut stack,
        now,
        PEER_A,
        bt_core::ClassOfDevice::UNSPECIFIED,
        0x00,
    );
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(
        commands[0].opcode,
        op::REJECT_SYNCHRONOUS_CONNECTION_REQUEST
    );
    assert!(
        stack.poll_event().is_none(),
        "the application must not see an unsupported synchronous request"
    );
}

#[test]
fn unknown_synchronous_handle_returns_its_host_buffer() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = HostConfig {
        controller_to_host_flow_control: true,
        sco_over_hci: true,
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);
    assert!(stack.sco_controller_to_host_flow_control());
    let unknown = ConnHandle::new(0x0abc).unwrap();

    stack
        .handle_sco_data(
            now,
            ScoHeader::new(unknown, PacketStatusFlag::CorrectlyReceived),
            &[1],
        )
        .unwrap();

    let command = stack
        .poll_command()
        .expect("a consumed synchronous buffer must be returned even for an unknown handle");
    assert_eq!(command.opcode(), op::HOST_NUMBER_OF_COMPLETED_PACKETS);
    let mut packet = [0u8; 259];
    let len = command.encode(&mut packet).unwrap();
    assert_eq!(&packet[3..len], &[1, 0xbc, 0x0a, 1, 0]);
}

#[test]
fn setup_and_teardown_sco_link() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = connected(&controller, now);

    establish_sco(&mut stack, &controller, now, ScoParams::default());

    let info = stack.sco_connection(sco_handle()).unwrap();
    assert_eq!(info.handle, sco_handle());
    assert_eq!(info.acl_handle, acl_handle());
    assert_eq!(info.addr, PEER_A);
    assert_eq!(info.link_type, ScoLinkType::Sco);
    assert_eq!(info.requested_packet_type, Some(ScoParams::SCO_PACKET_HV3));
    assert_eq!(info.requested_voice_setting, Some(VoiceSetting::CVSD));
    assert_eq!(info.tx_packet_length, 60);
    assert_eq!(info.rx_packet_length, 60);
    assert_eq!(stack.sco_connections().count(), 1);

    stack.disconnect_sco(sco_handle()).unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].opcode, op::DISCONNECT);
    controller.complete_default(&mut stack, now, &commands[0]);

    controller.disconnection_complete(
        &mut stack,
        now,
        Status::SUCCESS,
        sco_handle(),
        Status::SUCCESS,
    );

    let mut disconnected = false;
    while let Some(event) = stack.poll_event() {
        if let Event::ScoDisconnected { handle, reason } = event {
            assert_eq!(handle, sco_handle());
            assert_eq!(reason, Status::SUCCESS);
            disconnected = true;
        }
    }
    assert!(disconnected);
    assert!(stack.sco_connection(sco_handle()).is_none());
    assert!(stack.sco_connections().next().is_none());
}

#[test]
fn sco_disconnect_completion_timeout_releases_the_link() {
    // A synchronous `Disconnect` also uses `Command Status` plus
    // `Disconnection Complete`. A lost completion must not leave the link
    // marked as disconnecting forever.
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
    establish_link(&mut stack, &controller, now, acl_handle(), PEER_A);
    establish_sco(&mut stack, &controller, now, ScoParams::default());

    stack.disconnect_sco(sco_handle()).unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].opcode, op::DISCONNECT);
    controller.command_status(&mut stack, now, op::DISCONNECT, Status::SUCCESS);

    assert_eq!(stack.next_deadline(), Some(now.wrapping_add(timeout)));
    stack.handle_timeout(Instant::from_micros(99_999));
    assert!(stack.sco_connection(sco_handle()).is_some());

    stack.handle_timeout(Instant::from_micros(100_000));
    assert_eq!(
        stack.poll_event(),
        Some(Event::ScoDisconnected {
            handle: sco_handle(),
            reason: Status::HOST_TIMEOUT,
        })
    );
    assert!(stack.sco_connection(sco_handle()).is_none());
    assert!(stack.sco_connections().next().is_none());
}

#[test]
fn setup_uses_enhanced_command_for_esco() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = connected(&controller, now);

    let params = ScoParams::transparent_esco(bt_classic_core::EscoParams::transparent(
        8_000,
        60,
        0xffff,
        RetransmissionEffort::OptimizeLinkQuality,
    ));
    establish_sco(&mut stack, &controller, now, params);

    let info = stack.sco_connection(sco_handle()).unwrap();
    assert_eq!(info.link_type, ScoLinkType::Esco);
    // The enhanced command carries coding formats, not a Voice_Setting, so
    // there is no requested voice setting to report.
    assert_eq!(info.requested_voice_setting, None);
    assert_eq!(info.requested_packet_type, Some(params.packet_type));
}

#[test]
fn transparent_basic_setup_sends_transparent_air_and_linear_input() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = connected(&controller, now);

    let params = ScoParams::transparent_basic(EscoParams::transparent(
        8_000,
        60,
        8,
        RetransmissionEffort::OptimizeLinkQuality,
    ));
    stack.setup_sco(now, acl_handle(), params).unwrap();

    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].opcode, op::SETUP_SYNCHRONOUS_CONNECTION);
    assert_eq!(commands[0].packet[2], 17, "legacy setup parameter length");

    // Vol 4 Part E 6.12: bits 0-1 are the air coding format (3 =
    // transparent) and bits 8-9 the input coding format (0 = linear; 3 is
    // reserved). The 2-octet Voice_Setting follows the handle, bandwidths,
    // and max latency.
    let voice_setting = u16::from_le_bytes([commands[0].packet[15], commands[0].packet[16]]);
    assert_eq!(voice_setting & 0x0003, 0x0003, "transparent air coding");
    assert_eq!((voice_setting >> 8) & 0x0003, 0x0000, "linear input coding");
    assert_eq!(
        (voice_setting >> 6) & 0x0003,
        0x0001,
        "two's-complement input"
    );
    assert_eq!(
        (voice_setting >> 5) & 0x0001,
        0x0001,
        "16-bit input samples"
    );
    assert_eq!(voice_setting, 0x0063);
}

#[test]
fn sco_setup_is_rejected_on_an_aes_ccm_link() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = connected(&controller, now);
    set_encryption(&mut stack, &controller, now, EncryptionEnabled::OnAesCcm);

    assert_eq!(
        stack.setup_sco(now, acl_handle(), ScoParams::default()),
        Err(Error::InsufficientSecurity)
    );
    assert!(
        controller.poll_commands(&mut stack).is_empty(),
        "no setup command may be sent"
    );
}

#[test]
fn esco_setup_is_allowed_on_an_aes_ccm_link() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = connected(&controller, now);
    set_encryption(&mut stack, &controller, now, EncryptionEnabled::OnAesCcm);

    let params = ScoParams::transparent_esco(EscoParams::transparent(
        8_000,
        60,
        13,
        RetransmissionEffort::OptimizeLinkQuality,
    ));
    assert_eq!(stack.setup_sco(now, acl_handle(), params), Ok(()));
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(
        commands[0].opcode,
        op::ENHANCED_SETUP_SYNCHRONOUS_CONNECTION
    );
}

#[test]
fn sco_setup_is_allowed_on_an_e0_link() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = connected(&controller, now);
    set_encryption(&mut stack, &controller, now, EncryptionEnabled::OnE0);

    assert_eq!(
        stack.setup_sco(now, acl_handle(), ScoParams::default()),
        Ok(())
    );
}

#[test]
fn incoming_sco_request_is_rejected_on_an_aes_ccm_link() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = connected(&controller, now);
    set_encryption(&mut stack, &controller, now, EncryptionEnabled::OnAesCcm);
    stack.set_sco_acceptance(true);

    controller.connection_request(
        &mut stack,
        now,
        PEER_A,
        bt_core::ClassOfDevice::UNSPECIFIED,
        ScoLinkType::Sco.to_hci(),
    );
    assert!(
        stack.poll_event().is_none(),
        "a doomed SCO request is not surfaced"
    );

    // Vol 4 Part E 7.1.28: the Host rejects the request itself with Rejected
    // due to Security Reasons instead of leaving it for the application.
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(
        commands[0].opcode,
        op::REJECT_SYNCHRONOUS_CONNECTION_REQUEST
    );
    assert_eq!(
        commands[0].packet[9],
        HostRejectReason::REJECTED_DUE_TO_SECURITY_REASONS.raw()
    );
    assert_eq!(
        stack.accept_sco(now, acl_handle(), ScoParams::default()),
        Err(Error::NotFound)
    );
}

#[test]
fn incoming_esco_request_can_be_accepted_on_an_aes_ccm_link() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = connected(&controller, now);
    set_encryption(&mut stack, &controller, now, EncryptionEnabled::OnAesCcm);
    stack.set_sco_acceptance(true);

    controller.connection_request(
        &mut stack,
        now,
        PEER_A,
        bt_core::ClassOfDevice::UNSPECIFIED,
        ScoLinkType::Esco.to_hci(),
    );
    assert!(matches!(
        stack.poll_event(),
        Some(Event::ScoConnectionRequest {
            link_type: ScoLinkType::Esco,
            ..
        })
    ));

    let params = ScoParams::transparent_esco(EscoParams::transparent(
        8_000,
        60,
        13,
        RetransmissionEffort::OptimizeLinkQuality,
    ));
    assert_eq!(stack.accept_sco(now, acl_handle(), params), Ok(()));
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(
        commands[0].opcode,
        op::ENHANCED_ACCEPT_SYNCHRONOUS_CONNECTION_REQUEST
    );
}

#[test]
fn synchronous_link_change_updates_the_link() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = connected(&controller, now);
    establish_sco(&mut stack, &controller, now, ScoParams::default());

    controller.synchronous_connection_changed(
        &mut stack,
        now,
        Status::SUCCESS,
        sco_handle(),
        0x0c,
        0x08,
        72,
        72,
    );

    let info = stack.sco_connection(sco_handle()).unwrap();
    assert_eq!(info.retransmission_window, 0x08);
    assert_eq!(info.tx_packet_length, 72);

    let mut changed = false;
    while let Some(event) = stack.poll_event() {
        if let Event::ScoConnectionChanged {
            handle,
            status,
            retransmission_window,
            ..
        } = event
        {
            assert_eq!(handle, sco_handle());
            assert_eq!(status, Status::SUCCESS);
            assert_eq!(retransmission_window, 0x08);
            changed = true;
        }
    }
    assert!(changed);
}

#[test]
fn failed_synchronous_link_change_is_reported_without_updating_the_link() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = connected(&controller, now);
    establish_sco(&mut stack, &controller, now, ScoParams::default());
    while stack.poll_event().is_some() {}
    let before = stack.sco_connection(sco_handle()).unwrap();

    controller.synchronous_connection_changed(
        &mut stack,
        now,
        Status::REJECTED_DUE_TO_LIMITED_RESOURCES,
        sco_handle(),
        0x0c,
        0x08,
        72,
        72,
    );

    assert_eq!(stack.sco_connection(sco_handle()).unwrap(), before);
    assert!(matches!(
        stack.poll_event(),
        Some(Event::ScoConnectionChanged {
            handle,
            status,
            transmission_interval,
            retransmission_window,
            rx_packet_length,
            tx_packet_length,
        }) if handle == sco_handle()
            && status == Status::REJECTED_DUE_TO_LIMITED_RESOURCES
            && transmission_interval == before.transmission_interval
            && retransmission_window == before.retransmission_window
            && rx_packet_length == before.rx_packet_length
            && tx_packet_length == before.tx_packet_length
    ));
}

#[test]
fn packet_flow_uses_controller_credits() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = connected(&controller, now);
    establish_sco(&mut stack, &controller, now, ScoParams::default());
    while stack.poll_event().is_some() {}

    stack.sco_send(sco_handle(), &[1, 2, 3]).unwrap();
    stack.sco_send(sco_handle(), &[4, 5, 6]).unwrap();
    // The per-link TX queue is bounded independently of the controller.
    assert_eq!(stack.sco_send(sco_handle(), &[7]), Err(Error::WouldBlock));

    let mut out = [0u8; 64];
    let tx = stack.poll_sco(&mut out).unwrap();
    assert_eq!(tx.header.handle, sco_handle());
    assert_eq!(tx.header.packet_status, PacketStatusFlag::CorrectlyReceived);
    assert_eq!(tx.data, &[1, 2, 3]);
    assert_eq!(stack.outstanding_sco_packets(), 1);
    assert_eq!(stack.outstanding_sco_packets_for(sco_handle()), Some(1));

    let tx = stack.poll_sco(&mut out).unwrap();
    assert_eq!(tx.data, &[4, 5, 6]);
    assert_eq!(stack.outstanding_sco_packets(), 2);

    controller.completed_packets(&mut stack, now, sco_handle(), 2);
    assert_eq!(stack.outstanding_sco_packets(), 0);
    assert_eq!(stack.outstanding_sco_packets_for(sco_handle()), Some(0));
}

#[test]
fn sco_send_allows_a_zero_length_payload() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = connected(&controller, now);
    establish_sco(&mut stack, &controller, now, ScoParams::default());
    while stack.poll_event().is_some() {}

    stack.sco_send(sco_handle(), &[]).unwrap();

    let mut out = [0u8; 64];
    let tx = stack.poll_sco(&mut out).expect("empty synchronous packet");
    assert_eq!(tx.header.handle, sco_handle());
    assert_eq!(tx.header.packet_status, PacketStatusFlag::CorrectlyReceived);
    assert!(tx.data.is_empty());
}

#[test]
fn sco_send_rejects_payloads_over_the_negotiated_length() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = connected(&controller, now);
    establish_sco(&mut stack, &controller, now, ScoParams::default());
    while stack.poll_event().is_some() {}

    // `establish_sco` negotiates a 60-octet payload in each direction, below the
    // host's 64-octet `SCO_MTU`.
    assert_eq!(
        stack.sco_connection(sco_handle()).unwrap().tx_packet_length,
        60
    );
    stack.sco_send(sco_handle(), &[0; 60]).unwrap();
    assert_eq!(
        stack.sco_send(sco_handle(), &[0; 61]),
        Err(Error::InvalidParameter)
    );
}

#[test]
fn received_payloads_over_the_negotiated_length_are_dropped() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = connected(&controller, now);
    establish_sco(&mut stack, &controller, now, ScoParams::default());
    while stack.poll_event().is_some() {}

    // The inbound payload fits `SCO_MTU` but exceeds the negotiated 60-octet RX
    // length, so it is dropped and counted rather than delivered as audio.
    stack
        .handle_sco_data(
            now,
            ScoHeader::new(sco_handle(), PacketStatusFlag::CorrectlyReceived),
            &[0; 61],
        )
        .unwrap();
    assert!(stack.poll_event().is_none());
    assert_eq!(stack.sco_protocol_errors(), 1);
}

#[test]
fn controller_packet_limit_is_enforced() {
    let now = Instant::from_micros(0);
    let mut controller = FakeController::default();
    controller.sco_packets = 1;
    let mut stack = connected(&controller, now);
    establish_sco(&mut stack, &controller, now, ScoParams::default());
    while stack.poll_event().is_some() {}

    // `Total_Num_Synchronous_Data_Packets` is a credit limit from the first
    // packet: without a completion the advertised single buffer is all the
    // link may use.
    let mut out = [0u8; 64];
    stack.sco_send(sco_handle(), &[0]).unwrap();
    assert_eq!(stack.poll_sco(&mut out).map(|tx| tx.data), Some(&[0u8][..]));

    stack.sco_send(sco_handle(), &[1]).unwrap();
    stack.sco_send(sco_handle(), &[2]).unwrap();
    assert!(
        stack.poll_sco(&mut out).is_none(),
        "the second packet must wait for a completion"
    );

    controller.completed_packets(&mut stack, now, sco_handle(), 1);
    assert_eq!(stack.poll_sco(&mut out).map(|tx| tx.data), Some(&[1u8][..]));
    assert!(stack.poll_sco(&mut out).is_none());

    controller.completed_packets(&mut stack, now, sco_handle(), 1);
    assert_eq!(stack.poll_sco(&mut out).map(|tx| tx.data), Some(&[2u8][..]));
}

#[test]
fn synchronous_credit_budget_is_shared_by_all_links() {
    let now = Instant::from_micros(0);
    let mut controller = FakeController::default();
    // `Total_Num_Synchronous_Data_Packets` is one controller budget shared by
    // every synchronous link, not a per-link allowance.
    controller.sco_packets = 1;
    let mut stack = initialized(&controller, now);
    establish_link(&mut stack, &controller, now, acl_handle(), PEER_A);
    establish_link(&mut stack, &controller, now, acl_handle_b(), PEER_B);
    establish_sco_on_acl(
        &mut stack,
        &controller,
        now,
        acl_handle(),
        sco_handle(),
        PEER_A,
        ScoParams::default(),
    );
    establish_sco_on_acl(
        &mut stack,
        &controller,
        now,
        acl_handle_b(),
        sco_handle_b(),
        PEER_B,
        ScoParams::default(),
    );
    while stack.poll_event().is_some() {}
    assert_eq!(stack.sco_connections().count(), 2);

    stack.sco_send(sco_handle(), &[0x0a]).unwrap();
    stack.sco_send(sco_handle_b(), &[0x0b]).unwrap();

    let mut out = [0u8; 64];
    let owner = {
        let tx = stack
            .poll_sco(&mut out)
            .expect("the first packet uses the shared buffer");
        assert_eq!(tx.data.len(), 1);
        tx.header.handle
    };
    assert_eq!(stack.outstanding_sco_packets(), 1);
    let other = if owner == sco_handle() {
        sco_handle_b()
    } else {
        sco_handle()
    };
    assert_eq!(stack.outstanding_sco_packets_for(other), Some(0));

    // The other link still has a queued packet, but the single controller
    // buffer is occupied, so its per-link count must not admit it.
    assert!(
        stack.poll_sco(&mut out).is_none(),
        "two links must share the controller's synchronous budget"
    );

    // Tearing the owner down returns its in-flight packet to the shared budget.
    stack.disconnect_sco(owner).unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].opcode, op::DISCONNECT);
    controller.complete_default(&mut stack, now, &commands[0]);
    controller.disconnection_complete(&mut stack, now, Status::SUCCESS, owner, Status::SUCCESS);
    while stack.poll_event().is_some() {}

    assert!(stack.sco_connection(owner).is_none());
    assert_eq!(
        stack.outstanding_sco_packets(),
        0,
        "removing a link releases its outstanding packet"
    );

    // The surviving link can now use the buffer the removed link held.
    {
        let tx = stack
            .poll_sco(&mut out)
            .expect("released credit admits the surviving link");
        assert_eq!(tx.header.handle, other);
    }
    assert_eq!(stack.outstanding_sco_packets(), 1);

    // Tearing the last link down returns the shared count to zero.
    stack.disconnect_sco(other).unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    controller.complete_default(&mut stack, now, &commands[0]);
    controller.disconnection_complete(&mut stack, now, Status::SUCCESS, other, Status::SUCCESS);
    while stack.poll_event().is_some() {}
    assert_eq!(stack.outstanding_sco_packets(), 0);
    assert_eq!(stack.sco_connections().count(), 0);
}

#[test]
fn missing_synchronous_completions_stall_by_default() {
    // A controller that accepts synchronous flow control but never reports
    // completions leaves the advertised buffers permanently outstanding. The
    // conformant default therefore stops emitting once the count is used up.
    let now = Instant::from_micros(0);
    let mut controller = FakeController::default();
    controller.sco_packets = 1;
    let config = HostConfig {
        controller_to_host_flow_control: true,
        sco_over_hci: true,
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);
    establish_link(&mut stack, &controller, now, acl_handle(), PEER_A);
    establish_sco(&mut stack, &controller, now, ScoParams::default());
    while stack.poll_event().is_some() {}

    let mut out = [0u8; 64];
    stack.sco_send(sco_handle(), &[0]).unwrap();
    assert_eq!(stack.poll_sco(&mut out).map(|tx| tx.data), Some(&[0u8][..]));

    stack.sco_send(sco_handle(), &[1]).unwrap();
    assert!(
        stack.poll_sco(&mut out).is_none(),
        "the quirk is off, so the advertised count is a hard limit"
    );
}

#[test]
fn missing_synchronous_completions_do_not_silence_the_link_with_the_quirk() {
    // Some controllers accept synchronous flow control but never report
    // completions for synchronous packets. The opt-in per-controller quirk
    // keeps the link flowing instead of stalling after the advertised buffer
    // count.
    let now = Instant::from_micros(0);
    let mut controller = FakeController::default();
    controller.sco_packets = 1;
    let config = HostConfig {
        controller_to_host_flow_control: true,
        sco_over_hci: true,
        sco_missing_completion_quirk: true,
        ..HostConfig::default()
    };
    let mut stack = initialized_with(&controller, config, now);
    establish_link(&mut stack, &controller, now, acl_handle(), PEER_A);
    establish_sco(&mut stack, &controller, now, ScoParams::default());
    while stack.poll_event().is_some() {}

    assert!(stack.sco_host_to_controller_flow_control());

    let mut out = [0u8; 64];
    for byte in 0..8u8 {
        stack.sco_send(sco_handle(), &[byte]).unwrap();
        assert_eq!(
            stack.poll_sco(&mut out).map(|tx| tx.data),
            Some(&[byte][..]),
            "the quirk must keep the link flowing without controller completions"
        );
    }
}

#[test]
fn received_packets_are_delivered_and_overruns_are_visible() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = connected(&controller, now);
    establish_sco(&mut stack, &controller, now, ScoParams::default());
    while stack.poll_event().is_some() {}

    stack
        .handle_sco_data(
            now,
            ScoHeader::new(sco_handle(), PacketStatusFlag::CorrectlyReceived),
            &[9, 8, 7],
        )
        .unwrap();

    {
        let event = stack.poll_event().unwrap();
        match event {
            Event::ScoData {
                handle,
                packet_status,
                data,
            } => {
                assert_eq!(handle, sco_handle());
                assert_eq!(packet_status, PacketStatusFlag::CorrectlyReceived);
                assert_eq!(data, &[9, 8, 7]);
            }
            other => panic!("expected ScoData, got {other:?}"),
        }
    }

    // The previous packet has been consumed, so a new one is accepted.
    stack
        .handle_sco_data(
            now,
            ScoHeader::new(sco_handle(), PacketStatusFlag::PossiblyInvalid),
            &[6, 5],
        )
        .unwrap();
    assert!(matches!(
        stack.poll_event(),
        Some(Event::ScoData {
            packet_status: PacketStatusFlag::PossiblyInvalid,
            ..
        })
    ));

    // Queue a packet and then queue another without consuming it.
    stack
        .handle_sco_data(
            now,
            ScoHeader::new(sco_handle(), PacketStatusFlag::CorrectlyReceived),
            &[1],
        )
        .unwrap();
    stack
        .handle_sco_data(
            now,
            ScoHeader::new(sco_handle(), PacketStatusFlag::CorrectlyReceived),
            &[2],
        )
        .unwrap();
    assert_eq!(stack.sco_rx_overruns(), 1);
    assert!(matches!(
        stack.poll_event(),
        Some(Event::ScoData { data, .. }) if data == [1]
    ));
    assert!(matches!(
        stack.poll_event(),
        Some(Event::ScoRxOverrun { .. })
    ));
}

#[test]
fn unknown_synchronous_handles_are_counted_and_ignored() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = connected(&controller, now);

    stack
        .handle_sco_data(
            now,
            ScoHeader::new(
                ConnHandle::new(0x0abc).unwrap(),
                PacketStatusFlag::CorrectlyReceived,
            ),
            &[1],
        )
        .unwrap();
    assert_eq!(stack.sco_protocol_errors(), 1);
}

#[test]
fn incoming_sco_request_can_be_accepted() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = connected(&controller, now);
    stack.set_sco_acceptance(true);

    controller.connection_request(
        &mut stack,
        now,
        PEER_A,
        bt_core::ClassOfDevice::UNSPECIFIED,
        0x00,
    );

    let request = stack.poll_event().unwrap();
    match request {
        Event::ScoConnectionRequest { addr, link_type } => {
            assert_eq!(addr, PEER_A);
            assert_eq!(link_type, ScoLinkType::Sco);
        }
        other => panic!("expected ScoConnectionRequest, got {other:?}"),
    }

    stack
        .accept_sco(now, acl_handle(), ScoParams::default())
        .unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(
        commands[0].opcode,
        op::ACCEPT_SYNCHRONOUS_CONNECTION_REQUEST
    );
    controller.command_status(&mut stack, now, commands[0].opcode, Status::SUCCESS);

    controller.synchronous_connection_complete(
        &mut stack,
        now,
        Status::SUCCESS,
        sco_handle(),
        PEER_A,
        0x00,
        0,
        0,
        60,
        60,
        0,
    );
    assert!(stack.sco_connection(sco_handle()).is_some());
}

/// Inconsistent transport unit sizes are rejected before any command is sent.
#[test]
fn enhanced_setup_rejects_inconsistent_transport_unit_sizes() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = connected(&controller, now);

    let mut esco =
        EscoParams::transparent(8_000, 60, 13, RetransmissionEffort::OptimizeLinkQuality);
    esco.input_transport_unit_size = 1;
    esco.output_transport_unit_size = 1;
    assert_eq!(
        stack.setup_sco(now, acl_handle(), ScoParams::transparent_esco(esco)),
        Err(Error::InvalidParameter)
    );
    assert!(controller.poll_commands(&mut stack).is_empty());
}

#[test]
fn enhanced_accept_rejects_inconsistent_transport_unit_sizes() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = connected(&controller, now);
    stack.set_sco_acceptance(true);

    controller.connection_request(
        &mut stack,
        now,
        PEER_A,
        bt_core::ClassOfDevice::UNSPECIFIED,
        ScoLinkType::Esco.to_hci(),
    );
    assert!(matches!(
        stack.poll_event(),
        Some(Event::ScoConnectionRequest { .. })
    ));

    let mut esco =
        EscoParams::transparent(8_000, 60, 13, RetransmissionEffort::OptimizeLinkQuality);
    esco.input_transport_unit_size = 1;
    esco.output_transport_unit_size = 1;
    assert_eq!(
        stack.accept_sco(now, acl_handle(), ScoParams::transparent_esco(esco)),
        Err(Error::InvalidParameter)
    );
    assert!(controller.poll_commands(&mut stack).is_empty());
}

/// An incoming eSCO request accepted with enhanced parameters must use the
/// enhanced accept command with the spec's 63-octet payload and Packet_Type
/// between Max_Latency and Retransmission_Effort.
#[test]
fn incoming_esco_request_uses_the_enhanced_accept_layout() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = connected(&controller, now);
    stack.set_sco_acceptance(true);

    controller.connection_request(
        &mut stack,
        now,
        PEER_A,
        bt_core::ClassOfDevice::UNSPECIFIED,
        ScoLinkType::Esco.to_hci(),
    );

    match stack.poll_event().unwrap() {
        Event::ScoConnectionRequest { addr, link_type } => {
            assert_eq!(addr, PEER_A);
            assert_eq!(link_type, ScoLinkType::Esco);
        }
        other => panic!("expected ScoConnectionRequest, got {other:?}"),
    }

    let params = ScoParams::transparent_esco(EscoParams::transparent(
        8_000,
        60,
        13,
        RetransmissionEffort::OptimizeLinkQuality,
    ));
    stack.accept_sco(now, acl_handle(), params).unwrap();
    // The strict controller peer validates the enhanced-accept payload and
    // completes the link.
    service_sco_commands(
        &mut stack,
        &controller,
        now,
        PEER_A,
        sco_handle(),
        ScoLinkType::Esco,
    );

    let link = stack.sco_connection(sco_handle()).expect("eSCO link");
    assert_eq!(link.link_type, ScoLinkType::Esco);
}

#[test]
fn incoming_esco_accept_carries_zero_transport_unit_sizes() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = connected(&controller, now);
    stack.set_sco_acceptance(true);

    controller.connection_request(
        &mut stack,
        now,
        PEER_A,
        bt_core::ClassOfDevice::UNSPECIFIED,
        ScoLinkType::Esco.to_hci(),
    );
    assert!(matches!(
        stack.poll_event(),
        Some(Event::ScoConnectionRequest { .. })
    ));

    let params = ScoParams::transparent_esco(EscoParams::transparent(
        8_000,
        60,
        13,
        RetransmissionEffort::OptimizeLinkQuality,
    ));
    stack.accept_sco(now, acl_handle(), params).unwrap();

    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(
        commands[0].opcode,
        op::ENHANCED_ACCEPT_SYNCHRONOUS_CONNECTION_REQUEST
    );
    assert_eq!(
        commands[0].packet[2], 63,
        "enhanced accept parameter length"
    );
    assert_eq!(
        commands[0].packet.len(),
        66,
        "enhanced accept packet length"
    );
    // The 6-octet BD_ADDR occupies 3..9, so the eSCO block starts at 9 and its
    // transport unit sizes are the bytes at 59 and 60.
    assert_eq!(&commands[0].packet[3..9], &PEER_A.octets()[..]);
    assert_eq!(
        &commands[0].packet[59..61],
        &[0x00, 0x00],
        "HCI transport unit sizes"
    );
}

#[test]
fn incoming_esco_request_rejects_sco_parameters() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = connected(&controller, now);
    stack.set_sco_acceptance(true);

    controller.connection_request(
        &mut stack,
        now,
        PEER_A,
        bt_core::ClassOfDevice::UNSPECIFIED,
        ScoLinkType::Esco.to_hci(),
    );
    while stack.poll_event().is_some() {}

    // The default SCO parameters carry HV3, which is not an eSCO packet type.
    assert_eq!(
        stack.accept_sco(now, acl_handle(), ScoParams::cvsd()),
        Err(Error::InvalidParameter)
    );
    assert!(controller.poll_commands(&mut stack).is_empty());
}

#[test]
fn incoming_esco_request_rejects_sco_packet_type() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = connected(&controller, now);
    stack.set_sco_acceptance(true);

    controller.connection_request(
        &mut stack,
        now,
        PEER_A,
        bt_core::ClassOfDevice::UNSPECIFIED,
        ScoLinkType::Esco.to_hci(),
    );
    while stack.poll_event().is_some() {}

    // The transport matches the request, but the packet-type mask still offers
    // no eSCO packet type (Vol 4 Part E §7.1.46).
    let params = ScoParams {
        link_type: ScoLinkType::Esco,
        packet_type: ScoParams::SCO_PACKET_HV3,
        ..ScoParams::cvsd()
    };
    assert_eq!(
        stack.accept_sco(now, acl_handle(), params),
        Err(Error::InvalidParameter)
    );
    assert!(controller.poll_commands(&mut stack).is_empty());
}

#[test]
fn incoming_sco_request_rejects_esco_parameters() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = connected(&controller, now);
    stack.set_sco_acceptance(true);

    controller.connection_request(
        &mut stack,
        now,
        PEER_A,
        bt_core::ClassOfDevice::UNSPECIFIED,
        0x00,
    );
    while stack.poll_event().is_some() {}

    // Enhanced parameters would send the Enhanced Accept command for an SCO
    // request.
    let params = ScoParams::transparent_esco(EscoParams::transparent(
        8_000,
        60,
        13,
        RetransmissionEffort::OptimizeLinkQuality,
    ));
    assert_eq!(
        stack.accept_sco(now, acl_handle(), params),
        Err(Error::InvalidParameter)
    );
    assert!(controller.poll_commands(&mut stack).is_empty());
}

#[test]
fn incoming_sco_request_can_be_rejected() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = connected(&controller, now);
    stack.set_sco_acceptance(true);

    controller.connection_request(
        &mut stack,
        now,
        PEER_A,
        bt_core::ClassOfDevice::UNSPECIFIED,
        0x00,
    );
    while stack.poll_event().is_some() {}

    stack
        .reject_sco(
            acl_handle(),
            HostRejectReason::REJECTED_DUE_TO_LIMITED_RESOURCES,
        )
        .unwrap();
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(
        commands[0].opcode,
        op::REJECT_SYNCHRONOUS_CONNECTION_REQUEST
    );
    controller.complete_default(&mut stack, now, &commands[0]);

    assert!(stack.sco_connection(sco_handle()).is_none());
}

#[test]
fn incoming_sco_request_is_rejected_when_disabled() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = connected(&controller, now);

    controller.connection_request(
        &mut stack,
        now,
        PEER_A,
        bt_core::ClassOfDevice::UNSPECIFIED,
        0x00,
    );

    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(
        commands[0].opcode,
        op::REJECT_SYNCHRONOUS_CONNECTION_REQUEST
    );
}

#[test]
fn setup_failure_is_reported() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = connected(&controller, now);

    stack
        .setup_sco(now, acl_handle(), ScoParams::default())
        .unwrap();
    let commands = controller.poll_commands(&mut stack);
    controller.command_status(&mut stack, now, commands[0].opcode, Status::SUCCESS);
    controller.synchronous_connection_complete(
        &mut stack,
        now,
        Status::REJECTED_DUE_TO_LIMITED_RESOURCES,
        ConnHandle::new(0).unwrap(),
        PEER_A,
        0x00,
        0,
        0,
        0,
        0,
        0,
    );

    let mut failed = false;
    while let Some(event) = stack.poll_event() {
        if let Event::ScoConnectionFailed { addr, status } = event {
            assert_eq!(addr, PEER_A);
            assert_eq!(status, Status::REJECTED_DUE_TO_LIMITED_RESOURCES);
            failed = true;
        }
    }
    assert!(failed);
    assert!(stack.sco_connections().next().is_none());
}

#[test]
fn setup_timeout_enters_transport_fault() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = connected(&controller, now);

    stack
        .setup_sco(now, acl_handle(), ScoParams::default())
        .unwrap();
    let _ = controller.poll_commands(&mut stack);

    let deadline = stack.next_deadline().unwrap();
    stack.handle_timeout(deadline);

    let mut failed = false;
    while let Some(event) = stack.poll_event() {
        if let Event::ScoConnectionFailed { status, .. } = event {
            assert_eq!(status, Status::HOST_TIMEOUT);
            failed = true;
        }
    }
    assert!(failed);
    assert!(stack.is_faulted());
    assert_eq!(stack.command_credits(), 0);

    // A late Command Status must not restore the credit outside the reset
    // path; the host stays faulted until `retry_init`.
    controller.command_status(
        &mut stack,
        now,
        op::SETUP_SYNCHRONOUS_CONNECTION,
        Status::SUCCESS,
    );
    assert_eq!(stack.command_credits(), 0);
    assert!(stack.is_faulted());

    // A late completion for the timed-out request is torn down locally, but a
    // faulted host cannot emit the Disconnect command.
    controller.synchronous_connection_complete(
        &mut stack,
        now,
        Status::SUCCESS,
        sco_handle(),
        PEER_A,
        0x00,
        0,
        0,
        60,
        60,
        0,
    );
    assert!(controller.poll_commands(&mut stack).is_empty());
}

#[test]
fn acl_disconnection_releases_the_synchronous_link() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = connected(&controller, now);
    establish_sco(&mut stack, &controller, now, ScoParams::default());
    while stack.poll_event().is_some() {}

    controller.disconnection_complete(
        &mut stack,
        now,
        Status::SUCCESS,
        acl_handle(),
        Status::REMOTE_USER_TERMINATED_CONNECTION,
    );

    let mut sco_disconnected = false;
    let mut acl_disconnected = false;
    while let Some(event) = stack.poll_event() {
        match event {
            Event::ScoDisconnected { handle, reason } => {
                assert_eq!(handle, sco_handle());
                assert_eq!(reason, Status::REMOTE_USER_TERMINATED_CONNECTION);
                sco_disconnected = true;
            }
            Event::Disconnected { handle, .. } => {
                assert_eq!(handle, acl_handle());
                acl_disconnected = true;
            }
            _ => {}
        }
    }
    assert!(sco_disconnected);
    assert!(acl_disconnected);
    assert!(stack.sco_connection(sco_handle()).is_none());
}

#[test]
fn malformed_synchronous_events_are_rejected() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = connected(&controller, now);

    let result = stack.handle_hci_event(now, 0x2c, &[0x00, 0x02, 0x00]);
    assert_eq!(result, Err(Error::Malformed));
    assert!(stack.sco_connections().next().is_none());
}

#[test]
fn voice_setting_is_written_during_initialization_when_configured() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = HostConfig {
        voice_setting: Some(VoiceSetting::TRANSPARENT),
        ..HostConfig::default()
    };

    let mut stack = DefaultHost::new(config);
    stack.init(now);
    let outcome = controller.run_until_ready(&mut stack, now).unwrap();

    let command = outcome
        .commands
        .iter()
        .find(|command| command.opcode == op::WRITE_VOICE_SETTING)
        .expect("Write Voice Setting should be sent");
    assert_eq!(
        command.packet[3..5],
        VoiceSetting::TRANSPARENT.raw().to_le_bytes()
    );
}

#[test]
fn setup_reconfigures_an_existing_esco_link() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = connected(&controller, now);
    let original = EscoParams::transparent(8_000, 60, 8, RetransmissionEffort::OptimizeLinkQuality);
    establish_sco(
        &mut stack,
        &controller,
        now,
        ScoParams::transparent_esco(original),
    );
    while stack.poll_event().is_some() {}

    let mut changed = original;
    changed.max_latency = 13;
    let modified = ScoParams::transparent_esco(changed);
    assert_eq!(stack.setup_sco(now, sco_handle(), modified), Ok(()));
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(
        commands[0].opcode,
        op::ENHANCED_SETUP_SYNCHRONOUS_CONNECTION
    );
    assert_eq!(
        &commands[0].packet[3..5],
        &sco_handle().raw().to_le_bytes(),
        "the existing synchronous handle addresses the modification"
    );
    controller.command_status(&mut stack, now, commands[0].opcode, Status::SUCCESS);
    controller.synchronous_connection_changed(
        &mut stack,
        now,
        Status::SUCCESS,
        sco_handle(),
        0x0c,
        2,
        72,
        72,
    );
    let info = stack.sco_connection(sco_handle()).unwrap();
    assert_eq!(info.tx_packet_length, 72);
    assert_eq!(info.requested_packet_type, Some(modified.packet_type));
    assert!(matches!(
        stack.poll_event(),
        Some(Event::ScoConnectionChanged {
            handle,
            status: Status::SUCCESS,
            tx_packet_length: 72,
            ..
        }) if handle == sco_handle()
    ));
}

#[test]
fn change_sco_packet_type_uses_the_sco_link_type_table() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = connected(&controller, now);
    establish_sco(&mut stack, &controller, now, ScoParams::default());
    while stack.poll_event().is_some() {}

    assert_eq!(
        stack.change_sco_packet_type(sco_handle(), ScoParams::SCO_PACKET_HV3),
        Err(Error::InvalidParameter),
        "setup HV3 bits 0-2 are not the Change Connection Packet Type table"
    );
    assert_eq!(stack.change_sco_packet_type(sco_handle(), 0x0020), Ok(()));
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].opcode, op::CHANGE_CONNECTION_PACKET_TYPE);
    assert_eq!(&commands[0].packet[3..5], &sco_handle().raw().to_le_bytes());
    assert_eq!(&commands[0].packet[5..7], &0x0020u16.to_le_bytes());
    controller.command_status(&mut stack, now, commands[0].opcode, Status::SUCCESS);

    let mut params = Vec::new();
    params.push(Status::SUCCESS.raw());
    params.extend_from_slice(&sco_handle().raw().to_le_bytes());
    params.extend_from_slice(&0x0060u16.to_le_bytes());
    controller.event(
        &mut stack,
        now,
        event_code::CONNECTION_PACKET_TYPE_CHANGED,
        &params,
    );
    assert_eq!(
        stack
            .sco_connection(sco_handle())
            .unwrap()
            .requested_packet_type,
        Some(0x0060)
    );
    assert!(matches!(
        stack.poll_event(),
        Some(Event::ConnectionPacketTypeChanged {
            handle,
            status: Status::SUCCESS,
            packet_type: 0x0060,
        }) if handle == sco_handle()
    ));
}
