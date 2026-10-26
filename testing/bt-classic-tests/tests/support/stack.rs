//! Shared harness for tests that drive one or two sans-IO stacks over a
//! simulated ACL link.
#![allow(dead_code)]

use bt_classic_core::{
    BdAddr, ConnHandle, DefaultStack, Instant, PbFlag, StackConfig, Status, hci::codes::op,
};

use super::fake_controller::FakeController;

pub const PEER_A: BdAddr = BdAddr::new([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
pub const PEER_B: BdAddr = BdAddr::new([0x66, 0x55, 0x44, 0x33, 0x22, 0x11]);

pub fn initialized(controller: &FakeController, now: Instant) -> DefaultStack {
    initialized_with(controller, StackConfig::default(), now)
}

pub fn initialized_with(
    controller: &FakeController,
    config: StackConfig,
    now: Instant,
) -> DefaultStack {
    let mut stack = DefaultStack::new(config);
    stack.init(now);
    controller.run_until_ready(&mut stack, now).unwrap();
    stack
}

/// Completes the post-connection feature/version discovery sequence.
pub fn complete_link_info(
    stack: &mut DefaultStack,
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

/// Injects an ACL connection, completes the link-information sequence, and
/// drains the resulting application events.
pub fn establish_link(
    stack: &mut DefaultStack,
    controller: &FakeController,
    now: Instant,
    handle: ConnHandle,
    peer: BdAddr,
) {
    controller.connection_complete(stack, now, Status::SUCCESS, handle, peer, 0x01, false);
    complete_link_info(stack, controller, now, handle);
    while stack.poll_event().is_some() {}
}

/// Exchanges every pending ACL fragment in both directions until the stacks
/// are idle, completing each fragment on the sending side.
pub fn pump(
    a: &mut DefaultStack,
    ca: &FakeController,
    b: &mut DefaultStack,
    cb: &FakeController,
    now: Instant,
) {
    let mut buffer = [0u8; 1024];

    for _ in 0..4096 {
        let mut progressed = false;

        while let Some(tx) = a.poll_acl(&mut buffer) {
            let handle = tx.handle;
            let pb = tx.pb;
            let data = tx.data.to_vec();

            b.handle_acl_data(now, handle, pb, &data).unwrap();
            ca.completed_packets(a, now, handle, 1);
            progressed = true;
        }

        while let Some(tx) = b.poll_acl(&mut buffer) {
            let handle = tx.handle;
            let pb = tx.pb;
            let data = tx.data.to_vec();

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

/// Polls one complete outgoing PDU and acknowledges the ACL fragment.
pub fn poll_pdu(stack: &mut DefaultStack, controller: &FakeController, now: Instant) -> Vec<u8> {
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

pub struct Pair {
    pub a: DefaultStack,
    pub ca: FakeController,
    pub b: DefaultStack,
    pub cb: FakeController,
    pub handle: ConnHandle,
    pub now: Instant,
}

impl Pair {
    /// Creates two initialized stacks connected over a simulated ACL link.
    pub fn new(acl_mtu: u16) -> Self {
        Self::with_configs(acl_mtu, StackConfig::default(), StackConfig::default())
    }

    pub fn with_configs(acl_mtu: u16, a_config: StackConfig, b_config: StackConfig) -> Self {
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
        }
    }

    pub fn pump(&mut self) {
        pump(&mut self.a, &self.ca, &mut self.b, &self.cb, self.now);
    }

    /// Polls one complete ACL PDU from one stack and releases its controller
    /// credit.
    pub fn poll_pdu(&mut self, from_a: bool) -> Option<(ConnHandle, PbFlag, Vec<u8>)> {
        let mut buffer = [0u8; 1024];
        if from_a {
            let tx = self.a.poll_acl(&mut buffer)?;
            let result = (tx.handle, tx.pb, tx.data.to_vec());
            self.ca
                .completed_packets(&mut self.a, self.now, result.0, 1);
            Some(result)
        } else {
            let tx = self.b.poll_acl(&mut buffer)?;
            let result = (tx.handle, tx.pb, tx.data.to_vec());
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
