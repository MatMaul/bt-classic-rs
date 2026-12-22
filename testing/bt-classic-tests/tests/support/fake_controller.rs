//! A scripted HCI controller for integration tests.
//!
//! The controller records commands polled from the stack and answers them with
//! either default or overridden `Command Complete` events. It is intentionally
//! synchronous: tests decide when each event is delivered.
#![allow(dead_code)]

use bt_classic_core::{DefaultHost, EncryptionEnabled, Event};
use bt_core::{
    BdAddr, ClassOfDevice, ConnHandle, Instant, LinkKey, LinkKeyType, MAX_EIR_LEN, Role, Status,
    hci::codes, hci::codes::op,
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

/// One record in a plain `Inquiry Result` event.
///
/// A standard inquiry reports neither RSSI nor EIR data, so this record omits
/// both fields.
#[derive(Clone, Copy, Debug)]
pub struct InquiryRecord {
    /// Responding device address.
    pub addr: BdAddr,
    /// Page scan repetition mode.
    pub page_scan_repetition_mode: u8,
    /// Class of Device.
    pub class_of_device: ClassOfDevice,
    /// Clock offset.
    pub clock_offset: u16,
}

/// A deterministic, scripted HCI controller.
#[derive(Clone, Debug)]
pub struct FakeController {
    /// ACL payload limit reported by `Read Buffer Size`.
    pub acl_mtu: u16,
    /// ACL packet count reported by `Read Buffer Size`.
    pub acl_packets: u16,
    /// Synchronous payload limit reported by `Read Buffer Size`.
    pub sco_mtu: u8,
    /// Synchronous packet count reported by `Read Buffer Size`.
    pub sco_packets: u16,
    /// Voice setting returned by `Read Voice Setting`.
    pub voice_setting: u16,
    /// Local version return parameters (excluding status).
    pub local_version: [u8; 8],
    /// BD_ADDR in HCI wire order.
    pub bd_addr: [u8; 6],
    /// Local supported features (page 0).
    pub local_features: [u8; 8],
    /// Local extended features returned for `Read Local Extended Features`.
    pub local_extended_features: [u8; 8],
    /// Maximum local feature page number reported by `Read Local Extended`
    /// `Features`.
    pub max_feature_page: u8,
    /// Supported commands bitmap returned by `Read Local Supported Commands`.
    pub supported_commands: [u8; 64],
    status_overrides: Vec<(u16, u8)>,
}

impl Default for FakeController {
    fn default() -> Self {
        Self {
            acl_mtu: 1024,
            acl_packets: 8,
            sco_mtu: 60,
            sco_packets: 4,
            voice_setting: 0x0060,
            local_version: [
                0x0b, // HCI version 5.2
                0x00, 0x00, // HCI revision
                0x0b, // LMP version 5.2 (supports SSP and Secure Connections)
                0x0f, 0x00, // manufacturer
                0x00, 0x00, // LMP subversion
            ],
            bd_addr: [0x66, 0x55, 0x44, 0x33, 0x22, 0x11],
            local_features: [0xff; 8],
            local_extended_features: [0xff; 8],
            max_feature_page: 2,
            supported_commands: [0xff; 64],
            status_overrides: Vec::new(),
        }
    }
}

impl FakeController {
    /// Overrides the status returned by a command.
    pub fn set_status(&mut self, opcode: u16, status: u8) {
        self.status_overrides.push((opcode, status));
    }

    /// Returns the status override for a command, if one was set.
    pub fn override_status(&self, opcode: u16) -> Option<u8> {
        self.status_overrides
            .iter()
            .rev()
            .find(|(candidate, _)| *candidate == opcode)
            .map(|(_, status)| *status)
    }

    /// Polls and records every command the stack is willing to emit.
    pub fn poll_commands(&self, stack: &mut DefaultHost) -> Vec<CommandRecord> {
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
    pub fn complete_default(&self, stack: &mut DefaultHost, now: Instant, command: &CommandRecord) {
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
                    params.push(self.sco_mtu);
                    params.extend_from_slice(&self.acl_packets.to_le_bytes());
                    params.extend_from_slice(&self.sco_packets.to_le_bytes());
                }
                op::READ_VOICE_SETTING => {
                    params.extend_from_slice(&self.voice_setting.to_le_bytes());
                }
                op::READ_LOCAL_SUPPORTED_FEATURES => {
                    params.extend_from_slice(&self.local_features);
                }
                op::READ_LOCAL_SUPPORTED_COMMANDS => {
                    params.extend_from_slice(&self.supported_commands);
                }
                op::READ_LOCAL_EXTENDED_FEATURES => {
                    let page = command.packet.get(3).copied().unwrap_or(0);
                    params.push(page);
                    params.push(self.max_feature_page);
                    if page == 2 {
                        params.extend_from_slice(&self.local_extended_features);
                    } else {
                        params.extend_from_slice(&[0; 8]);
                    }
                }
                op::READ_ENCRYPTION_KEY_SIZE => {
                    // Echo the handle and report a full-strength key by default.
                    params.extend_from_slice(&command.packet[3..5]);
                    params.push(16);
                }
                op::ROLE_DISCOVERY => {
                    // Echo the handle and report the Central role by default.
                    params.extend_from_slice(&command.packet[3..5]);
                    params.push(Role::Central.to_hci());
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
        stack: &mut DefaultHost,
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

    /// Answers `Role Discovery` with the given handle and current role.
    pub fn role_discovery_complete(
        &self,
        stack: &mut DefaultHost,
        now: Instant,
        handle: ConnHandle,
        role: Role,
    ) {
        let mut params = Vec::with_capacity(4);
        params.push(Status::SUCCESS.raw());
        params.extend_from_slice(&handle.raw().to_le_bytes());
        params.push(role.to_hci());
        self.command_complete(stack, now, op::ROLE_DISCOVERY, &params);
    }

    /// Sends a `Command Status`.
    pub fn command_status(
        &self,
        stack: &mut DefaultHost,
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
        stack: &mut DefaultHost,
        now: Instant,
        handle: bt_core::ConnHandle,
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

    /// Sends a raw event through the public ingress API.
    pub fn event(&self, stack: &mut DefaultHost, now: Instant, code: u8, params: &[u8]) {
        stack
            .handle_hci_event(now, code, params)
            .expect("event should parse");
    }

    /// Sends an `Inquiry Complete` event.
    pub fn inquiry_complete(&self, stack: &mut DefaultHost, now: Instant, status: Status) {
        self.event(
            stack,
            now,
            codes::event_code::INQUIRY_COMPLETE,
            &[status.raw()],
        );
    }

    /// Sends an `Inquiry Result` event containing the given records.
    ///
    /// This is the event a controller emits in the default standard inquiry
    /// mode; it carries neither RSSI nor EIR data.
    pub fn inquiry_result(&self, stack: &mut DefaultHost, now: Instant, records: &[InquiryRecord]) {
        let mut params = Vec::with_capacity(1 + records.len() * 14);
        params.push(records.len() as u8);
        for record in records {
            params.extend_from_slice(&record.addr.octets());
            params.push(record.page_scan_repetition_mode);
            params.push(0); // reserved
            params.push(0); // reserved
            params.extend_from_slice(&record.class_of_device.to_hci_bytes());
            params.extend_from_slice(&record.clock_offset.to_le_bytes());
        }
        self.event(stack, now, codes::event_code::INQUIRY_RESULT, &params);
    }

    /// Sends an `Inquiry Result with RSSI` event containing one record.
    #[allow(clippy::too_many_arguments)]
    pub fn inquiry_result_with_rssi(
        &self,
        stack: &mut DefaultHost,
        now: Instant,
        addr: BdAddr,
        page_scan_repetition_mode: u8,
        class_of_device: ClassOfDevice,
        clock_offset: u16,
        rssi: i8,
    ) {
        let mut params = Vec::with_capacity(15);
        params.push(1);
        params.extend_from_slice(&addr.octets());
        params.push(page_scan_repetition_mode);
        params.push(0);
        params.extend_from_slice(&class_of_device.to_hci_bytes());
        params.extend_from_slice(&clock_offset.to_le_bytes());
        params.push(rssi as u8);
        self.event(
            stack,
            now,
            codes::event_code::INQUIRY_RESULT_WITH_RSSI,
            &params,
        );
    }

    /// Sends an `Extended Inquiry Result` event.
    #[allow(clippy::too_many_arguments)]
    pub fn extended_inquiry_result(
        &self,
        stack: &mut DefaultHost,
        now: Instant,
        addr: BdAddr,
        page_scan_repetition_mode: u8,
        class_of_device: ClassOfDevice,
        clock_offset: u16,
        rssi: i8,
        eir: &[u8],
    ) {
        // The EIR field is fixed at 240 octets and zero-padded; a controller
        // never shortens it.
        let mut params = Vec::with_capacity(15 + MAX_EIR_LEN);
        params.push(1);
        params.extend_from_slice(&addr.octets());
        params.push(page_scan_repetition_mode);
        params.push(0);
        params.extend_from_slice(&class_of_device.to_hci_bytes());
        params.extend_from_slice(&clock_offset.to_le_bytes());
        params.push(rssi as u8);
        params.extend_from_slice(&eir[..eir.len().min(MAX_EIR_LEN)]);
        params.resize(15 + MAX_EIR_LEN, 0);
        self.event(
            stack,
            now,
            codes::event_code::EXTENDED_INQUIRY_RESULT,
            &params,
        );
    }

    /// Sends a `Connection Complete` event.
    #[allow(clippy::too_many_arguments)]
    pub fn connection_complete(
        &self,
        stack: &mut DefaultHost,
        now: Instant,
        status: Status,
        handle: ConnHandle,
        addr: BdAddr,
        link_type: u8,
        encryption_enabled: bool,
    ) {
        let mut params = Vec::with_capacity(11);
        params.push(status.raw());
        params.extend_from_slice(&handle.raw().to_le_bytes());
        params.extend_from_slice(&addr.octets());
        params.push(link_type);
        params.push(u8::from(encryption_enabled));
        self.event(stack, now, codes::event_code::CONNECTION_COMPLETE, &params);
    }

    /// Sends a `Synchronous Connection Complete` event.
    #[allow(clippy::too_many_arguments)]
    pub fn synchronous_connection_complete(
        &self,
        stack: &mut DefaultHost,
        now: Instant,
        status: Status,
        handle: ConnHandle,
        addr: BdAddr,
        link_type: u8,
        transmission_interval: u8,
        retransmission_window: u8,
        rx_packet_length: u16,
        tx_packet_length: u16,
        air_mode: u8,
    ) {
        let mut params = Vec::with_capacity(17);
        params.push(status.raw());
        params.extend_from_slice(&handle.raw().to_le_bytes());
        params.extend_from_slice(&addr.octets());
        params.push(link_type);
        params.push(transmission_interval);
        params.push(retransmission_window);
        params.extend_from_slice(&rx_packet_length.to_le_bytes());
        params.extend_from_slice(&tx_packet_length.to_le_bytes());
        params.push(air_mode);
        self.event(
            stack,
            now,
            codes::event_code::SYNCHRONOUS_CONNECTION_COMPLETE,
            &params,
        );
    }

    /// Sends a `Synchronous Connection Changed` event.
    #[allow(clippy::too_many_arguments)]
    pub fn synchronous_connection_changed(
        &self,
        stack: &mut DefaultHost,
        now: Instant,
        status: Status,
        handle: ConnHandle,
        transmission_interval: u8,
        retransmission_window: u8,
        rx_packet_length: u16,
        tx_packet_length: u16,
    ) {
        let mut params = Vec::with_capacity(9);
        params.push(status.raw());
        params.extend_from_slice(&handle.raw().to_le_bytes());
        params.push(transmission_interval);
        params.push(retransmission_window);
        params.extend_from_slice(&rx_packet_length.to_le_bytes());
        params.extend_from_slice(&tx_packet_length.to_le_bytes());
        self.event(
            stack,
            now,
            codes::event_code::SYNCHRONOUS_CONNECTION_CHANGED,
            &params,
        );
    }

    /// Sends a `Connection Request` event.
    pub fn connection_request(
        &self,
        stack: &mut DefaultHost,
        now: Instant,
        addr: BdAddr,
        class_of_device: ClassOfDevice,
        link_type: u8,
    ) {
        let mut params = Vec::with_capacity(10);
        params.extend_from_slice(&addr.octets());
        params.extend_from_slice(&class_of_device.to_hci_bytes());
        params.push(link_type);
        self.event(stack, now, codes::event_code::CONNECTION_REQUEST, &params);
    }

    /// Sends a `Disconnection Complete` event.
    pub fn disconnection_complete(
        &self,
        stack: &mut DefaultHost,
        now: Instant,
        status: Status,
        handle: ConnHandle,
        reason: Status,
    ) {
        let mut params = Vec::with_capacity(4);
        params.push(status.raw());
        params.extend_from_slice(&handle.raw().to_le_bytes());
        params.push(reason.raw());
        self.event(
            stack,
            now,
            codes::event_code::DISCONNECTION_COMPLETE,
            &params,
        );
    }

    /// Sends a `Remote Name Request Complete` event.
    pub fn remote_name_request_complete(
        &self,
        stack: &mut DefaultHost,
        now: Instant,
        status: Status,
        addr: BdAddr,
        name: &[u8],
    ) {
        // The name field is fixed at 248 octets and zero-padded.
        let mut params = Vec::with_capacity(7 + 248);
        params.push(status.raw());
        params.extend_from_slice(&addr.octets());
        params.extend_from_slice(&name[..name.len().min(248)]);
        params.resize(7 + 248, 0);
        self.event(
            stack,
            now,
            codes::event_code::REMOTE_NAME_REQUEST_COMPLETE,
            &params,
        );
    }

    /// Sends a `Read Remote Supported Features Complete` event.
    pub fn read_remote_supported_features_complete(
        &self,
        stack: &mut DefaultHost,
        now: Instant,
        status: Status,
        handle: ConnHandle,
        features: [u8; 8],
    ) {
        let mut params = Vec::with_capacity(11);
        params.push(status.raw());
        params.extend_from_slice(&handle.raw().to_le_bytes());
        params.extend_from_slice(&features);
        self.event(
            stack,
            now,
            codes::event_code::READ_REMOTE_SUPPORTED_FEATURES_COMPLETE,
            &params,
        );
    }

    /// Sends a `Read Remote Extended Features Complete` event.
    #[allow(clippy::too_many_arguments)]
    pub fn read_remote_extended_features_complete(
        &self,
        stack: &mut DefaultHost,
        now: Instant,
        status: Status,
        handle: ConnHandle,
        page_number: u8,
        max_page_number: u8,
        features: [u8; 8],
    ) {
        let mut params = Vec::with_capacity(13);
        params.push(status.raw());
        params.extend_from_slice(&handle.raw().to_le_bytes());
        params.push(page_number);
        params.push(max_page_number);
        params.extend_from_slice(&features);
        self.event(
            stack,
            now,
            codes::event_code::READ_REMOTE_EXTENDED_FEATURES_COMPLETE,
            &params,
        );
    }

    /// Sends a `Read Remote Version Information Complete` event.
    #[allow(clippy::too_many_arguments)]
    pub fn read_remote_version_information_complete(
        &self,
        stack: &mut DefaultHost,
        now: Instant,
        status: Status,
        handle: ConnHandle,
        version: u8,
        manufacturer: u16,
        subversion: u16,
    ) {
        let mut params = Vec::with_capacity(9);
        params.push(status.raw());
        params.extend_from_slice(&handle.raw().to_le_bytes());
        params.push(version);
        params.extend_from_slice(&manufacturer.to_le_bytes());
        params.extend_from_slice(&subversion.to_le_bytes());
        self.event(
            stack,
            now,
            codes::event_code::READ_REMOTE_VERSION_INFORMATION_COMPLETE,
            &params,
        );
    }

    /// Sends a `Role Change` event.
    pub fn role_change(
        &self,
        stack: &mut DefaultHost,
        now: Instant,
        status: Status,
        addr: BdAddr,
        role: Role,
    ) {
        let mut params = Vec::with_capacity(8);
        params.push(status.raw());
        params.extend_from_slice(&addr.octets());
        params.push(role.to_hci());
        self.event(stack, now, codes::event_code::ROLE_CHANGE, &params);
    }

    /// Sends a `Link Key Request` event.
    pub fn link_key_request(&self, stack: &mut DefaultHost, now: Instant, addr: BdAddr) {
        self.event(
            stack,
            now,
            codes::event_code::LINK_KEY_REQUEST,
            &addr.octets(),
        );
    }

    /// Sends a `Link Key Notification` event.
    pub fn link_key_notification(
        &self,
        stack: &mut DefaultHost,
        now: Instant,
        addr: BdAddr,
        key: &LinkKey,
        key_type: LinkKeyType,
    ) {
        let mut params = Vec::with_capacity(23);
        params.extend_from_slice(&addr.octets());
        params.extend_from_slice(key.as_bytes());
        params.push(key_type.to_hci());
        self.event(
            stack,
            now,
            codes::event_code::LINK_KEY_NOTIFICATION,
            &params,
        );
    }

    /// Sends a `PIN Code Request` event.
    pub fn pin_code_request(&self, stack: &mut DefaultHost, now: Instant, addr: BdAddr) {
        self.event(
            stack,
            now,
            codes::event_code::PIN_CODE_REQUEST,
            &addr.octets(),
        );
    }

    /// Sends an `IO Capability Request` event.
    pub fn io_capability_request(&self, stack: &mut DefaultHost, now: Instant, addr: BdAddr) {
        self.event(
            stack,
            now,
            codes::event_code::IO_CAPABILITY_REQUEST,
            &addr.octets(),
        );
    }

    /// Sends an `IO Capability Response` event.
    pub fn io_capability_response(
        &self,
        stack: &mut DefaultHost,
        now: Instant,
        addr: BdAddr,
        io_capability: u8,
        oob_data_present: u8,
        authentication_requirements: u8,
    ) {
        let mut params = Vec::with_capacity(9);
        params.extend_from_slice(&addr.octets());
        params.push(io_capability);
        params.push(oob_data_present);
        params.push(authentication_requirements);
        self.event(
            stack,
            now,
            codes::event_code::IO_CAPABILITY_RESPONSE,
            &params,
        );
    }

    /// Sends a `User Confirmation Request` event.
    pub fn user_confirmation_request(
        &self,
        stack: &mut DefaultHost,
        now: Instant,
        addr: BdAddr,
        numeric_value: u32,
    ) {
        let mut params = Vec::with_capacity(10);
        params.extend_from_slice(&addr.octets());
        params.extend_from_slice(&numeric_value.to_le_bytes());
        self.event(
            stack,
            now,
            codes::event_code::USER_CONFIRMATION_REQUEST,
            &params,
        );
    }

    /// Sends a `User Passkey Request` event.
    pub fn user_passkey_request(&self, stack: &mut DefaultHost, now: Instant, addr: BdAddr) {
        self.event(
            stack,
            now,
            codes::event_code::USER_PASSKEY_REQUEST,
            &addr.octets(),
        );
    }

    /// Sends a `User Passkey Notification` event.
    pub fn user_passkey_notification(
        &self,
        stack: &mut DefaultHost,
        now: Instant,
        addr: BdAddr,
        passkey: u32,
    ) {
        let mut params = Vec::with_capacity(10);
        params.extend_from_slice(&addr.octets());
        params.extend_from_slice(&passkey.to_le_bytes());
        self.event(
            stack,
            now,
            codes::event_code::USER_PASSKEY_NOTIFICATION,
            &params,
        );
    }

    /// Sends a `Remote OOB Data Request` event.
    pub fn remote_oob_data_request(&self, stack: &mut DefaultHost, now: Instant, addr: BdAddr) {
        self.event(
            stack,
            now,
            codes::event_code::REMOTE_OOB_DATA_REQUEST,
            &addr.octets(),
        );
    }

    /// Sends a `Simple Pairing Complete` event.
    pub fn simple_pairing_complete(
        &self,
        stack: &mut DefaultHost,
        now: Instant,
        status: Status,
        addr: BdAddr,
    ) {
        let mut params = Vec::with_capacity(7);
        params.push(status.raw());
        params.extend_from_slice(&addr.octets());
        self.event(
            stack,
            now,
            codes::event_code::SIMPLE_PAIRING_COMPLETE,
            &params,
        );
    }

    /// Sends an `Authentication Complete` event.
    pub fn authentication_complete(
        &self,
        stack: &mut DefaultHost,
        now: Instant,
        status: Status,
        handle: ConnHandle,
    ) {
        let mut params = Vec::with_capacity(3);
        params.push(status.raw());
        params.extend_from_slice(&handle.raw().to_le_bytes());
        self.event(
            stack,
            now,
            codes::event_code::AUTHENTICATION_COMPLETE,
            &params,
        );
    }

    /// Sends a version 1 `Encryption Change` event.
    pub fn encryption_change(
        &self,
        stack: &mut DefaultHost,
        now: Instant,
        status: Status,
        handle: ConnHandle,
        encryption: EncryptionEnabled,
    ) {
        let mut params = Vec::with_capacity(4);
        params.push(status.raw());
        params.extend_from_slice(&handle.raw().to_le_bytes());
        params.push(encryption.raw());
        self.event(stack, now, codes::event_code::ENCRYPTION_CHANGE, &params);
    }

    /// Sends a version 2 `Encryption Change` event with a key size.
    pub fn encryption_change_v2(
        &self,
        stack: &mut DefaultHost,
        now: Instant,
        status: Status,
        handle: ConnHandle,
        encryption: EncryptionEnabled,
        key_size: u8,
    ) {
        let mut params = Vec::with_capacity(5);
        params.push(status.raw());
        params.extend_from_slice(&handle.raw().to_le_bytes());
        params.push(encryption.raw());
        params.push(key_size);
        self.event(stack, now, codes::event_code::ENCRYPTION_CHANGE_V2, &params);
    }

    /// Sends a `Read Encryption Key Size` command completion.
    pub fn read_encryption_key_size_complete(
        &self,
        stack: &mut DefaultHost,
        now: Instant,
        status: Status,
        handle: ConnHandle,
        key_size: u8,
    ) {
        let mut params = Vec::with_capacity(4);
        params.push(status.raw());
        params.extend_from_slice(&handle.raw().to_le_bytes());
        params.push(key_size);
        self.command_complete(stack, now, op::READ_ENCRYPTION_KEY_SIZE, &params);
    }

    /// Sends a `Keypress Notification` event.
    pub fn keypress_notification(
        &self,
        stack: &mut DefaultHost,
        now: Instant,
        addr: BdAddr,
        notification_type: u8,
    ) {
        let mut params = Vec::with_capacity(7);
        params.extend_from_slice(&addr.octets());
        params.push(notification_type);
        self.event(
            stack,
            now,
            codes::event_code::KEYPRESS_NOTIFICATION,
            &params,
        );
    }

    /// Drives the stack through initialization, answering every command with a
    /// default completion.
    pub fn run_until_ready(
        &self,
        stack: &mut DefaultHost,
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
