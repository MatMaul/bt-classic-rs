//! A scripted HCI controller for integration tests.
//!
//! The controller records commands polled from the stack and answers them with
//! either default or overridden `Command Complete` events. It is intentionally
//! synchronous: tests decide when each event is delivered.
#![allow(dead_code)]

use bt_classic_sansio::{
    BdAddr, DefaultStack, Event, Instant, Status,
    hci::codes::{self, op},
};

/// A command polled from the stack.
#[derive(Clone, Debug)]
pub struct CommandRecord {
    /// HCI opcode.
    pub opcode: u16,
    /// Complete encoded HCI packet.
    pub packet: Vec<u8>,
}

/// The result of driving initialization to completion.
#[derive(Debug)]
pub struct InitOutcome {
    /// Commands sent by the stack, in order.
    pub commands: Vec<CommandRecord>,
    /// The `Ready` event details.
    pub ready: (BdAddr, u16),
}

/// A deterministic, scripted HCI controller.
#[derive(Clone, Debug)]
pub struct FakeController {
    /// ACL payload limit reported by `Read Buffer Size`.
    pub acl_mtu: u16,
    /// ACL packet count reported by `Read Buffer Size`.
    pub acl_packets: u16,
    /// Local version return parameters (excluding status).
    pub local_version: [u8; 8],
    /// BD_ADDR in HCI wire order.
    pub bd_addr: [u8; 6],
    /// Local supported features.
    pub local_features: [u8; 8],
    status_overrides: Vec<(u16, u8)>,
}

impl Default for FakeController {
    fn default() -> Self {
        Self {
            acl_mtu: 1024,
            acl_packets: 8,
            local_version: [
                0x0b, // HCI version 5.2
                0x00, 0x00, // HCI revision
                0x0b, // LMP version 5.2 (supports SSP and Secure Connections)
                0x0f, 0x00, // manufacturer
                0x00, 0x00, // LMP subversion
            ],
            bd_addr: [0x66, 0x55, 0x44, 0x33, 0x22, 0x11],
            local_features: [0xff; 8],
            status_overrides: Vec::new(),
        }
    }
}

impl FakeController {
    /// Overrides the status returned by a command.
    pub fn set_status(&mut self, opcode: u16, status: u8) {
        self.status_overrides.push((opcode, status));
    }

    /// Polls and records every command the stack is willing to emit.
    pub fn poll_commands(&self, stack: &mut DefaultStack) -> Vec<CommandRecord> {
        let mut records = Vec::new();
        while let Some(command) = stack.poll_command() {
            let mut packet = [0u8; 259];
            let len = command
                .encode(&mut packet)
                .expect("command buffer too small");
            records.push(CommandRecord {
                opcode: command.opcode(),
                packet: packet[..len].to_vec(),
            });
        }
        records
    }

    /// Sends a default `Command Complete` for a command.
    pub fn complete_default(
        &self,
        stack: &mut DefaultStack,
        now: Instant,
        command: &CommandRecord,
    ) {
        let status = self
            .status_overrides
            .iter()
            .rev()
            .find(|(opcode, _)| *opcode == command.opcode)
            .map(|(_, status)| *status)
            .unwrap_or(Status::SUCCESS.raw());

        let mut params = vec![status];
        if status == Status::SUCCESS.raw() {
            match command.opcode {
                op::READ_LOCAL_VERSION_INFORMATION => {
                    params.extend_from_slice(&self.local_version);
                }
                op::READ_BD_ADDR => params.extend_from_slice(&self.bd_addr),
                op::READ_BUFFER_SIZE => {
                    params.extend_from_slice(&self.acl_mtu.to_le_bytes());
                    params.push(0); // SCO payload length
                    params.extend_from_slice(&self.acl_packets.to_le_bytes());
                    params.extend_from_slice(&0u16.to_le_bytes()); // SCO packets
                }
                op::READ_LOCAL_SUPPORTED_FEATURES => {
                    params.extend_from_slice(&self.local_features);
                }
                _ => {}
            }
        }

        self.command_complete(stack, now, command.opcode, &params);
    }

    /// Sends a `Command Complete` with explicit return parameters (including
    /// the status octet).
    pub fn command_complete(
        &self,
        stack: &mut DefaultStack,
        now: Instant,
        opcode: u16,
        params: &[u8],
    ) {
        let mut event = Vec::with_capacity(3 + params.len());
        event.push(1); // Num_HCI_Command_Packets
        event.extend_from_slice(&opcode.to_le_bytes());
        event.extend_from_slice(params);
        stack
            .handle_hci_event(now, codes::event_code::COMMAND_COMPLETE, &event)
            .expect("command complete event should parse");
    }

    /// Sends a `Command Status`.
    pub fn command_status(
        &self,
        stack: &mut DefaultStack,
        now: Instant,
        opcode: u16,
        status: Status,
    ) {
        let mut event = Vec::with_capacity(4);
        event.push(status.raw());
        event.push(1); // Num_HCI_Command_Packets
        event.extend_from_slice(&opcode.to_le_bytes());
        stack
            .handle_hci_event(now, codes::event_code::COMMAND_STATUS, &event)
            .expect("command status event should parse");
    }

    /// Sends a `Number Of Completed Packets` event.
    pub fn completed_packets(
        &self,
        stack: &mut DefaultStack,
        now: Instant,
        handle: bt_classic_sansio::ConnHandle,
        count: u16,
    ) {
        let mut event = Vec::with_capacity(5);
        event.push(1);
        event.extend_from_slice(&handle.raw().to_le_bytes());
        event.extend_from_slice(&count.to_le_bytes());
        stack
            .handle_hci_event(now, codes::event_code::NUMBER_OF_COMPLETED_PACKETS, &event)
            .expect("completed packets event should parse");
    }

    /// Drives the stack through initialization, answering every command with a
    /// default completion.
    pub fn run_until_ready(
        &self,
        stack: &mut DefaultStack,
        now: Instant,
    ) -> Result<InitOutcome, String> {
        let mut commands = Vec::new();

        for _ in 0..64 {
            let polled = self.poll_commands(stack);
            if polled.is_empty() {
                let mut ready = None;
                let mut failure = None;
                while let Some(event) = stack.poll_event() {
                    match event {
                        Event::Ready { bd_addr, acl_mtu } => ready = Some((bd_addr, acl_mtu)),
                        Event::InitFailed { stage, status } => failure = Some((stage, status)),
                        _ => {}
                    }
                }

                if let Some((stage, status)) = failure {
                    return Err(format!("init failed at {stage:?}: {status:?}"));
                }
                if let Some(ready) = ready {
                    return Ok(InitOutcome { commands, ready });
                }
                return Err("stack made no progress during initialization".into());
            }

            for command in polled {
                self.complete_default(stack, now, &command);
                commands.push(command);
            }
        }

        Err("initialization did not complete within 64 command rounds".into())
    }
}
