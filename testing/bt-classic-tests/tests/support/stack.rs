//! Shared harness for tests that drive one or two sans-IO stacks over a
//! simulated ACL link.
#![allow(dead_code)]

use bt_classic_core::{DefaultHost, HostConfig, ScanEnable, ScoLinkType, ScoParams, VoiceSetting};
use bt_core::{BdAddr, ClassOfDevice, ConnHandle, Instant, PbFlag, Role, Status, hci::codes::op};

use super::fake_controller::FakeController;

pub const PEER_A: BdAddr = BdAddr::new([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
pub const PEER_B: BdAddr = BdAddr::new([0x66, 0x55, 0x44, 0x33, 0x22, 0x11]);

pub fn initialized(controller: &FakeController, now: Instant) -> DefaultHost {
    initialized_with(controller, HostConfig::default(), now)
}

pub fn initialized_with(
    controller: &FakeController,
    config: HostConfig,
    now: Instant,
) -> DefaultHost {
    bt_classic_tests::log::init();
    let mut stack = DefaultHost::new(config);
    stack.init(now);
    controller.run_until_ready(&mut stack, now).unwrap();
    stack
}

/// Completes the post-connection feature/version discovery sequence.
pub fn complete_link_info(
    stack: &mut DefaultHost,
    controller: &FakeController,
    now: Instant,
    handle: ConnHandle,
) {
    for _ in 0..8 {
        let commands = controller.poll_commands(stack);
        if commands.is_empty() {
            break;
        }
        for command in commands {
            match command.opcode {
                op::ROLE_DISCOVERY => {
                    let role = stack
                        .connection(handle)
                        .map(|connection| connection.role)
                        .unwrap_or(Role::Central);
                    controller.role_discovery_complete(stack, now, handle, role);
                }
                op::READ_REMOTE_SUPPORTED_FEATURES => {
                    controller.command_status(stack, now, command.opcode, Status::SUCCESS);
                    // Page 0 with the Extended Features bit (bit 63) set and
                    // the Secure Simple Pairing controller bit (bit 51) set.
                    controller.read_remote_supported_features_complete(
                        stack,
                        now,
                        Status::SUCCESS,
                        handle,
                        [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x19, 0x91],
                    );
                }
                op::READ_REMOTE_EXTENDED_FEATURES => {
                    controller.command_status(stack, now, command.opcode, Status::SUCCESS);
                    // Command packet: [opcode(2), len, handle(2), page].
                    let page = command.packet.get(5).copied().unwrap_or(0);
                    let features = if page == 0 { [0x22; 8] } else { [0x01; 8] };
                    controller.read_remote_extended_features_complete(
                        stack,
                        now,
                        Status::SUCCESS,
                        handle,
                        page,
                        1,
                        features,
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
                op::WRITE_LINK_SUPERVISION_TIMEOUT | op::READ_ENCRYPTION_KEY_SIZE => {
                    controller.complete_default(stack, now, &command);
                }
                other => panic!("unexpected link-info opcode 0x{other:04x}"),
            }
        }
    }
}

/// Completes the commands queued while setting up a test link.
fn complete_setup_commands(stack: &mut DefaultHost, controller: &FakeController, now: Instant) {
    loop {
        let commands = controller.poll_commands(stack);
        if commands.is_empty() {
            break;
        }
        for command in commands {
            match command.opcode {
                op::WRITE_SCAN_ENABLE => controller.complete_default(stack, now, &command),
                op::ACCEPT_CONNECTION_REQUEST => {
                    controller.command_status(stack, now, command.opcode, Status::SUCCESS);
                }
                other => panic!("unexpected setup opcode 0x{other:04x}"),
            }
        }
    }
}

/// Injects an ACL connection, completes the link-information sequence, and
/// drains the resulting application events.
///
/// The link is established the way a controller establishes an inbound one: a
/// `Connection Request` is reported, the host accepts it, and only then does
/// `Connection Complete` arrive. A successful completion with no outstanding
/// procedure is deliberately rejected by the host.
pub fn establish_link(
    stack: &mut DefaultHost,
    controller: &FakeController,
    now: Instant,
    handle: ConnHandle,
    peer: BdAddr,
) {
    stack
        .set_scan_enable(ScanEnable::Both)
        .expect("enable page scan");
    complete_setup_commands(stack, controller, now);

    controller.connection_request(stack, now, peer, ClassOfDevice::UNSPECIFIED, 0x01);
    stack
        .accept_connection(peer, Role::Central)
        .expect("accept the inbound link");
    complete_setup_commands(stack, controller, now);

    controller.connection_complete(stack, now, Status::SUCCESS, handle, peer, 0x01, false);
    complete_link_info(stack, controller, now, handle);
    while stack.poll_event().is_some() {}
}

/// Exchanges every pending ACL fragment in both directions until the stacks
/// are idle, completing each fragment on the sending side.
pub fn pump(
    a: &mut DefaultHost,
    ca: &FakeController,
    b: &mut DefaultHost,
    cb: &FakeController,
    now: Instant,
) {
    let mut max_from_a = 0;
    let mut max_from_b = 0;
    pump_recording(a, ca, b, cb, now, &mut max_from_a, &mut max_from_b);
}

/// Like [`pump`], but records the largest ACL fragment each side emits.
fn pump_recording(
    a: &mut DefaultHost,
    ca: &FakeController,
    b: &mut DefaultHost,
    cb: &FakeController,
    now: Instant,
    max_from_a: &mut usize,
    max_from_b: &mut usize,
) {
    let mut buffer = [0u8; 1024];

    for _ in 0..4096 {
        let mut progressed = false;

        while let Some(tx) = a.poll_acl(&mut buffer) {
            let handle = tx.handle;
            let pb = tx.pb;
            let data = tx.data.to_vec();
            *max_from_a = (*max_from_a).max(data.len());

            b.handle_acl_data(now, handle, pb, &data).unwrap();
            ca.completed_packets(a, now, handle, 1);
            progressed = true;
        }

        while let Some(tx) = b.poll_acl(&mut buffer) {
            let handle = tx.handle;
            let pb = tx.pb;
            let data = tx.data.to_vec();
            *max_from_b = (*max_from_b).max(data.len());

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

/// Completes the synchronous-connection HCI commands a fake controller
/// receives.
///
/// The legacy `Setup Synchronous Connection` command is checked for the CVSD
/// voice setting, 8 kHz bandwidth in both directions, and HV3 packets. A
/// profile that opens a transparent eSCO link through the legacy command uses
/// the eSCO packet-type mask and transparent air coding with linear input; the
/// completion then uses `enhanced_link_type`. Plain SCO (CVSD) completes as
/// SCO.
pub fn service_sco_commands(
    stack: &mut DefaultHost,
    controller: &FakeController,
    now: Instant,
    peer: BdAddr,
    sco_handle: ConnHandle,
    enhanced_link_type: ScoLinkType,
) {
    for command in controller.poll_commands(stack) {
        let status = controller
            .override_status(command.opcode)
            .map(Status::new)
            .unwrap_or(Status::SUCCESS);
        match command.opcode {
            op::SETUP_SYNCHRONOUS_CONNECTION => {
                assert_eq!(command.packet[2], 17, "legacy setup parameter length");
                assert_eq!(
                    &command.packet[5..9],
                    &8_000u32.to_le_bytes(),
                    "transmit bandwidth"
                );
                assert_eq!(
                    &command.packet[9..13],
                    &8_000u32.to_le_bytes(),
                    "receive bandwidth"
                );
                let voice_setting = u16::from_le_bytes([command.packet[15], command.packet[16]]);
                assert!(
                    voice_setting == VoiceSetting::CVSD.raw()
                        || voice_setting == VoiceSetting::TRANSPARENT.raw(),
                    "unexpected voice setting 0x{voice_setting:04x}"
                );
                let packet_type = u16::from_le_bytes([command.packet[18], command.packet[19]]);
                assert!(
                    packet_type == ScoParams::SCO_PACKET_HV3
                        || packet_type == ScoParams::ESCO_PACKET_MASK,
                    "unexpected packet type 0x{packet_type:04x}"
                );
                let link_type = if voice_setting == VoiceSetting::TRANSPARENT.raw() {
                    enhanced_link_type
                } else {
                    ScoLinkType::Sco
                };
                controller.command_status(stack, now, command.opcode, status);
                if status.is_success() {
                    controller.synchronous_connection_complete(
                        stack,
                        now,
                        Status::SUCCESS,
                        sco_handle,
                        peer,
                        link_type.to_hci(),
                        0x0c,
                        0x04,
                        60,
                        60,
                        0x02,
                    );
                }
            }
            op::ENHANCED_SETUP_SYNCHRONOUS_CONNECTION => {
                // Core v5.4 Vol 4 Part E 7.1.45: the enhanced command carries
                // the 2-octet handle, the 55-octet eSCO block with Packet_Type
                // inserted between Max_Latency and Retransmission_Effort.
                // Validate the layout only when the controller accepts the
                // command; the fallback test deliberately rejects it first.
                if status.is_success() {
                    assert_eq!(command.packet[2], 59, "enhanced setup parameter length");
                    assert_eq!(command.packet.len(), 62, "enhanced setup packet length");
                    let packet_type = u16::from_le_bytes([command.packet[59], command.packet[60]]);
                    assert_eq!(
                        packet_type,
                        ScoParams::ESCO_PACKET_MASK,
                        "enhanced setup packet type"
                    );
                    assert_eq!(
                        command.packet[61], 0x02,
                        "enhanced setup retransmission effort"
                    );
                }
                controller.command_status(stack, now, command.opcode, status);
                if status.is_success() {
                    controller.synchronous_connection_complete(
                        stack,
                        now,
                        Status::SUCCESS,
                        sco_handle,
                        peer,
                        enhanced_link_type.to_hci(),
                        0x0c,
                        0x04,
                        60,
                        60,
                        0x02,
                    );
                }
            }
            op::ENHANCED_ACCEPT_SYNCHRONOUS_CONNECTION_REQUEST => {
                // Core v5.4 Vol 4 Part E 7.1.46: BD_ADDR followed by the same
                // 55-octet block with Packet_Type before Retransmission_Effort.
                if status.is_success() {
                    assert_eq!(command.packet[2], 63, "enhanced accept parameter length");
                    assert_eq!(command.packet.len(), 66, "enhanced accept packet length");
                    let packet_type = u16::from_le_bytes([command.packet[63], command.packet[64]]);
                    assert_eq!(
                        packet_type,
                        ScoParams::ESCO_PACKET_MASK,
                        "enhanced accept packet type"
                    );
                    assert_eq!(
                        command.packet[65], 0x02,
                        "enhanced accept retransmission effort"
                    );
                }
                controller.command_status(stack, now, command.opcode, status);
                if status.is_success() {
                    controller.synchronous_connection_complete(
                        stack,
                        now,
                        Status::SUCCESS,
                        sco_handle,
                        peer,
                        enhanced_link_type.to_hci(),
                        0x0c,
                        0x04,
                        60,
                        60,
                        0x02,
                    );
                }
            }
            op::DISCONNECT => {
                controller.command_status(stack, now, command.opcode, Status::SUCCESS);
                controller.disconnection_complete(
                    stack,
                    now,
                    Status::SUCCESS,
                    sco_handle,
                    Status::CONNECTION_TERMINATED_BY_LOCAL_HOST,
                );
            }
            other => panic!("unexpected HCI command 0x{other:04x}"),
        }
    }
}

pub fn l2cap_pdu(cid: u16, payload: &[u8]) -> Vec<u8> {
    let mut pdu = Vec::new();
    pdu.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    pdu.extend_from_slice(&cid.to_le_bytes());
    pdu.extend_from_slice(payload);
    pdu
}

pub fn signal_command(code: u8, identifier: u8, data: &[u8]) -> Vec<u8> {
    let mut pdu = Vec::new();
    pdu.push(code);
    pdu.push(identifier);
    pdu.extend_from_slice(&(data.len() as u16).to_le_bytes());
    pdu.extend_from_slice(data);
    pdu
}

/// Answers an Extended Features Information Request polled from `stack`,
/// advertising ERTM (bit 3) and FCS (bit 5) support.
pub fn answer_feature_query(
    stack: &mut DefaultHost,
    now: Instant,
    handle: ConnHandle,
    query: &[u8],
) {
    answer_feature_query_with_mask(stack, now, handle, query, (1u32 << 3) | (1u32 << 5));
}

/// Answers an Extended Features Information Request with an explicit mask.
pub fn answer_feature_query_with_mask(
    stack: &mut DefaultHost,
    now: Instant,
    handle: ConnHandle,
    query: &[u8],
    mask: u32,
) {
    assert_eq!(
        query[4], 0x0a,
        "expected an Information Request before the Configure Request"
    );
    let mut data = Vec::new();
    data.extend_from_slice(&2u16.to_le_bytes()); // Extended Features
    data.extend_from_slice(&0u16.to_le_bytes()); // Success
    data.extend_from_slice(&mask.to_le_bytes());
    let packet = l2cap_pdu(0x0001, &signal_command(0x0b, query[5], &data));
    stack
        .handle_acl_data(now, handle, PbFlag::Complete, &packet)
        .unwrap();
}

/// Polls one complete outgoing PDU and acknowledges the ACL fragment.
pub fn poll_pdu(stack: &mut DefaultHost, controller: &FakeController, now: Instant) -> Vec<u8> {
    let mut buffer = [0u8; 1024];
    let tx = stack
        .poll_acl(&mut buffer)
        .expect("expected an outgoing PDU");
    assert!(
        tx.pb.is_first(),
        "test expects a single non-continuing fragment"
    );
    let handle = tx.handle;
    let data = tx.data.to_vec();
    controller.completed_packets(stack, now, handle, 1);
    data
}

pub struct Pair {
    pub a: DefaultHost,
    pub ca: FakeController,
    pub b: DefaultHost,
    pub cb: FakeController,
    pub handle: ConnHandle,
    pub now: Instant,
    /// The largest ACL fragment `a` emitted during [`Pair::pump`] or
    /// [`Pair::poll_pdu`].
    pub max_outgoing_a: usize,
    /// The largest ACL fragment `b` emitted during [`Pair::pump`] or
    /// [`Pair::poll_pdu`].
    pub max_outgoing_b: usize,
}

impl Pair {
    /// Creates two initialized stacks connected over a simulated ACL link.
    pub fn new(acl_mtu: u16) -> Self {
        Self::with_configs(acl_mtu, HostConfig::default(), HostConfig::default())
    }

    pub fn with_configs(acl_mtu: u16, a_config: HostConfig, b_config: HostConfig) -> Self {
        let now = Instant::from_micros(0);
        let mut ca = FakeController::default();
        let mut cb = FakeController::default();
        ca.acl_mtu = acl_mtu;
        cb.acl_mtu = acl_mtu;

        let mut a = initialized_with(&ca, a_config, now);
        let mut b = initialized_with(&cb, b_config, now);
        let handle = ConnHandle::new(1).unwrap();
        establish_link(&mut a, &ca, now, handle, PEER_A);
        establish_link(&mut b, &cb, now, handle, PEER_B);

        Self {
            a,
            ca,
            b,
            cb,
            handle,
            now,
            max_outgoing_a: 0,
            max_outgoing_b: 0,
        }
    }

    /// Drops the ACL link on both sides. The stacks keep their events.
    pub fn disconnect(&mut self) {
        let reason = Status::REMOTE_USER_TERMINATED_CONNECTION;
        for (stack, controller) in [(&mut self.a, &self.ca), (&mut self.b, &self.cb)] {
            controller.disconnection_complete(
                stack,
                self.now,
                Status::SUCCESS,
                self.handle,
                reason,
            );
        }
    }

    /// Connects the stacks again after [`Pair::disconnect`]. Both controllers
    /// assign `handle` to the new link.
    pub fn reconnect(&mut self, handle: ConnHandle) {
        self.handle = handle;
        establish_link(&mut self.a, &self.ca, self.now, handle, PEER_A);
        establish_link(&mut self.b, &self.cb, self.now, handle, PEER_B);
    }

    pub fn pump(&mut self) {
        pump_recording(
            &mut self.a,
            &self.ca,
            &mut self.b,
            &self.cb,
            self.now,
            &mut self.max_outgoing_a,
            &mut self.max_outgoing_b,
        );
    }

    /// Polls one complete ACL PDU from one stack and releases its controller
    /// credit.
    pub fn poll_pdu(&mut self, from_a: bool) -> Option<(ConnHandle, PbFlag, Vec<u8>)> {
        let mut buffer = [0u8; 1024];
        if from_a {
            let tx = self.a.poll_acl(&mut buffer)?;
            let result = (tx.handle, tx.pb, tx.data.to_vec());
            self.max_outgoing_a = self.max_outgoing_a.max(result.2.len());
            self.ca
                .completed_packets(&mut self.a, self.now, result.0, 1);
            Some(result)
        } else {
            let tx = self.b.poll_acl(&mut buffer)?;
            let result = (tx.handle, tx.pb, tx.data.to_vec());
            self.max_outgoing_b = self.max_outgoing_b.max(result.2.len());
            self.cb
                .completed_packets(&mut self.b, self.now, result.0, 1);
            Some(result)
        }
    }

    pub fn deliver(&mut self, from_a: bool, packet: (ConnHandle, PbFlag, Vec<u8>)) {
        let (handle, pb, data) = packet;
        if from_a {
            self.b.handle_acl_data(self.now, handle, pb, &data).unwrap();
        } else {
            self.a.handle_acl_data(self.now, handle, pb, &data).unwrap();
        }
    }
}
