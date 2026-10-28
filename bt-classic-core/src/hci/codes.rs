//! HCI constants: opcodes, event codes, status values, and event masks.

use core::fmt;

/// HCI Opcode Group Field values.
pub mod ogf {
    /// Link Control commands.
    pub const LINK_CONTROL: u8 = 0x01;
    /// Link Policy commands.
    pub const LINK_POLICY: u8 = 0x02;
    /// Controller and Baseband commands.
    pub const CONTROLLER_BASEBAND: u8 = 0x03;
    /// Informational Parameters commands.
    pub const INFO_PARAMETERS: u8 = 0x04;
    /// Status Parameters commands.
    pub const STATUS_PARAMETERS: u8 = 0x05;
    /// Testing commands.
    pub const TESTING: u8 = 0x06;
}

/// Builds an HCI opcode from an Opcode Group Field and Opcode Command Field.
pub const fn opcode(ogf: u8, ocf: u16) -> u16 {
    ((ogf as u16) << 10) | (ocf & 0x03ff)
}

/// Opcodes implemented by this core.
pub mod op {
    use super::{ogf, opcode};

    // Controller and Baseband.
    pub const SET_EVENT_MASK: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0001);
    pub const RESET: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0003);
    pub const WRITE_LOCAL_NAME: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0013);
    pub const WRITE_CONNECTION_ACCEPT_TIMEOUT: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0016);
    pub const WRITE_PAGE_TIMEOUT: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0018);
    pub const WRITE_SCAN_ENABLE: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x001a);
    pub const WRITE_AUTHENTICATION_ENABLE: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0020);
    pub const WRITE_CLASS_OF_DEVICE: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0024);
    pub const READ_VOICE_SETTING: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0025);
    pub const WRITE_VOICE_SETTING: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0026);
    pub const SET_CONTROLLER_TO_HOST_FLOW_CONTROL: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0031);
    pub const HOST_BUFFER_SIZE: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0033);
    pub const WRITE_LINK_SUPERVISION_TIMEOUT: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0037);
    pub const WRITE_EXTENDED_INQUIRY_RESPONSE: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0052);
    pub const WRITE_SIMPLE_PAIRING_MODE: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0056);
    pub const SET_EVENT_MASK_PAGE_2: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0063);
    pub const WRITE_SECURE_CONNECTIONS_HOST_SUPPORT: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x007a);

    // Informational Parameters.
    pub const READ_LOCAL_VERSION_INFORMATION: u16 = opcode(ogf::INFO_PARAMETERS, 0x0001);
    pub const READ_LOCAL_SUPPORTED_FEATURES: u16 = opcode(ogf::INFO_PARAMETERS, 0x0003);
    pub const READ_BUFFER_SIZE: u16 = opcode(ogf::INFO_PARAMETERS, 0x0005);
    pub const READ_BD_ADDR: u16 = opcode(ogf::INFO_PARAMETERS, 0x0009);

    // Link Control.
    pub const INQUIRY: u16 = opcode(ogf::LINK_CONTROL, 0x0001);
    pub const INQUIRY_CANCEL: u16 = opcode(ogf::LINK_CONTROL, 0x0002);
    pub const CREATE_CONNECTION: u16 = opcode(ogf::LINK_CONTROL, 0x0005);
    pub const DISCONNECT: u16 = opcode(ogf::LINK_CONTROL, 0x0006);
    pub const CREATE_CONNECTION_CANCEL: u16 = opcode(ogf::LINK_CONTROL, 0x0008);
    pub const ACCEPT_CONNECTION_REQUEST: u16 = opcode(ogf::LINK_CONTROL, 0x0009);
    pub const REJECT_CONNECTION_REQUEST: u16 = opcode(ogf::LINK_CONTROL, 0x000a);
    pub const SETUP_SYNCHRONOUS_CONNECTION: u16 = opcode(ogf::LINK_CONTROL, 0x0028);
    pub const ACCEPT_SYNCHRONOUS_CONNECTION_REQUEST: u16 = opcode(ogf::LINK_CONTROL, 0x0029);
    pub const REJECT_SYNCHRONOUS_CONNECTION_REQUEST: u16 = opcode(ogf::LINK_CONTROL, 0x002a);
    pub const ENHANCED_SETUP_SYNCHRONOUS_CONNECTION: u16 = opcode(ogf::LINK_CONTROL, 0x003d);
    pub const ENHANCED_ACCEPT_SYNCHRONOUS_CONNECTION_REQUEST: u16 =
        opcode(ogf::LINK_CONTROL, 0x003e);
    pub const LINK_KEY_REQUEST_REPLY: u16 = opcode(ogf::LINK_CONTROL, 0x000b);
    pub const LINK_KEY_REQUEST_NEGATIVE_REPLY: u16 = opcode(ogf::LINK_CONTROL, 0x000c);
    pub const PIN_CODE_REQUEST_REPLY: u16 = opcode(ogf::LINK_CONTROL, 0x000d);
    pub const PIN_CODE_REQUEST_NEGATIVE_REPLY: u16 = opcode(ogf::LINK_CONTROL, 0x000e);
    pub const AUTHENTICATION_REQUESTED: u16 = opcode(ogf::LINK_CONTROL, 0x0011);
    pub const SET_CONNECTION_ENCRYPTION: u16 = opcode(ogf::LINK_CONTROL, 0x0013);
    pub const REMOTE_NAME_REQUEST: u16 = opcode(ogf::LINK_CONTROL, 0x0019);
    pub const REMOTE_NAME_REQUEST_CANCEL: u16 = opcode(ogf::LINK_CONTROL, 0x001a);
    pub const READ_REMOTE_SUPPORTED_FEATURES: u16 = opcode(ogf::LINK_CONTROL, 0x001b);
    pub const READ_REMOTE_EXTENDED_FEATURES: u16 = opcode(ogf::LINK_CONTROL, 0x001c);
    pub const READ_REMOTE_VERSION_INFORMATION: u16 = opcode(ogf::LINK_CONTROL, 0x001d);
    pub const READ_CLOCK_OFFSET: u16 = opcode(ogf::LINK_CONTROL, 0x001f);
    pub const ROLE_DISCOVERY: u16 = opcode(ogf::LINK_CONTROL, 0x0021);
    pub const IO_CAPABILITY_REQUEST_REPLY: u16 = opcode(ogf::LINK_CONTROL, 0x002b);
    pub const USER_CONFIRMATION_REQUEST_REPLY: u16 = opcode(ogf::LINK_CONTROL, 0x002c);
    pub const USER_CONFIRMATION_REQUEST_NEGATIVE_REPLY: u16 = opcode(ogf::LINK_CONTROL, 0x002d);
    pub const USER_PASSKEY_REQUEST_REPLY: u16 = opcode(ogf::LINK_CONTROL, 0x002e);
    pub const USER_PASSKEY_REQUEST_NEGATIVE_REPLY: u16 = opcode(ogf::LINK_CONTROL, 0x002f);
    pub const REMOTE_OOB_DATA_REQUEST_REPLY: u16 = opcode(ogf::LINK_CONTROL, 0x0030);
    pub const REMOTE_OOB_DATA_REQUEST_NEGATIVE_REPLY: u16 = opcode(ogf::LINK_CONTROL, 0x0033);
    pub const IO_CAPABILITY_REQUEST_NEGATIVE_REPLY: u16 = opcode(ogf::LINK_CONTROL, 0x0034);
}

/// HCI event codes implemented or recognized by the core.
pub mod event_code {
    pub const INQUIRY_COMPLETE: u8 = 0x01;
    pub const INQUIRY_RESULT: u8 = 0x02;
    pub const CONNECTION_COMPLETE: u8 = 0x03;
    pub const CONNECTION_REQUEST: u8 = 0x04;
    pub const DISCONNECTION_COMPLETE: u8 = 0x05;
    pub const AUTHENTICATION_COMPLETE: u8 = 0x06;
    pub const REMOTE_NAME_REQUEST_COMPLETE: u8 = 0x07;
    pub const ENCRYPTION_CHANGE: u8 = 0x08;
    pub const READ_REMOTE_SUPPORTED_FEATURES_COMPLETE: u8 = 0x0b;
    pub const READ_REMOTE_VERSION_INFORMATION_COMPLETE: u8 = 0x0c;
    pub const COMMAND_COMPLETE: u8 = 0x0e;
    pub const COMMAND_STATUS: u8 = 0x0f;
    pub const HARDWARE_ERROR: u8 = 0x10;
    pub const FLUSH_OCCURRED: u8 = 0x11;
    pub const ROLE_CHANGE: u8 = 0x12;
    pub const NUMBER_OF_COMPLETED_PACKETS: u8 = 0x13;
    pub const SYNCHRONOUS_CONNECTION_COMPLETE: u8 = 0x2c;
    pub const SYNCHRONOUS_CONNECTION_CHANGED: u8 = 0x2d;
    pub const PIN_CODE_REQUEST: u8 = 0x16;
    pub const LINK_KEY_REQUEST: u8 = 0x17;
    pub const LINK_KEY_NOTIFICATION: u8 = 0x18;
    pub const DATA_BUFFER_OVERFLOW: u8 = 0x1a;
    pub const INQUIRY_RESULT_WITH_RSSI: u8 = 0x22;
    pub const READ_REMOTE_EXTENDED_FEATURES_COMPLETE: u8 = 0x23;
    pub const EXTENDED_INQUIRY_RESULT: u8 = 0x2f;
    pub const IO_CAPABILITY_REQUEST: u8 = 0x31;
    pub const IO_CAPABILITY_RESPONSE: u8 = 0x32;
    pub const USER_CONFIRMATION_REQUEST: u8 = 0x33;
    pub const USER_PASSKEY_REQUEST: u8 = 0x34;
    pub const REMOTE_OOB_DATA_REQUEST: u8 = 0x35;
    pub const SIMPLE_PAIRING_COMPLETE: u8 = 0x36;
    pub const USER_PASSKEY_NOTIFICATION: u8 = 0x3b;
    pub const KEYPRESS_NOTIFICATION: u8 = 0x3c;
    pub const ENCRYPTION_CHANGE_V2: u8 = 0x59;
}

/// Default page-0 event mask.
///
/// Bit `n` enables the event with code `n + 1`. This mask enables the BR/EDR
/// events needed by GAP, L2CAP, synchronous audio, and security handling.
pub const EVENT_MASK_DEFAULT: u64 = ((1u64 << 0x23) - 1)
    // Synchronous Connection Complete (0x2C) and Changed (0x2D) sit between
    // the page-0 gap and the page-2 events enabled by the second range.
    | (1u64 << (event_code::SYNCHRONOUS_CONNECTION_COMPLETE - 1))
    | (1u64 << (event_code::SYNCHRONOUS_CONNECTION_CHANGED - 1))
    | (((1u64 << 0x3c) - 1) & !((1u64 << 0x2e) - 1));

/// Default page-2 event mask.
///
/// Enables Encryption Change (v2), whose event code is `0x59` and whose page-2
/// bit is `0x19`.
pub const EVENT_MASK_PAGE_2_DEFAULT: u64 = 1u64 << 0x19;

/// An HCI status or error code.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct Status(u8);

impl Status {
    /// Success.
    pub const SUCCESS: Self = Self(0x00);
    /// Unknown HCI command.
    pub const UNKNOWN_HCI_COMMAND: Self = Self(0x01);
    /// Unknown connection identifier.
    pub const UNKNOWN_CONNECTION_IDENTIFIER: Self = Self(0x02);
    /// Hardware failure.
    pub const HARDWARE_FAILURE: Self = Self(0x03);
    /// Page timeout.
    pub const PAGE_TIMEOUT: Self = Self(0x04);
    /// Authentication failure.
    pub const AUTHENTICATION_FAILURE: Self = Self(0x05);
    /// PIN or key missing.
    pub const PIN_OR_KEY_MISSING: Self = Self(0x06);
    /// Memory capacity exceeded.
    pub const MEMORY_CAPACITY_EXCEEDED: Self = Self(0x07);
    /// Connection timeout.
    pub const CONNECTION_TIMEOUT: Self = Self(0x08);
    /// Maximum number of connections reached.
    pub const MAX_NUMBER_OF_CONNECTIONS: Self = Self(0x09);
    /// Command disallowed.
    pub const COMMAND_DISALLOWED: Self = Self(0x0c);
    /// Connection rejected due to limited resources.
    pub const CONNECTION_REJECTED_LIMITED_RESOURCES: Self = Self(0x0d);
    /// Connection rejected for security reasons.
    pub const CONNECTION_REJECTED_SECURITY_REASONS: Self = Self(0x0e);
    /// Connection rejected due to an unacceptable BD_ADDR.
    pub const CONNECTION_REJECTED_UNACCEPTABLE_BD_ADDR: Self = Self(0x0f);
    /// Connection accept timeout exceeded.
    pub const CONNECTION_ACCEPT_TIMEOUT_EXCEEDED: Self = Self(0x10);
    /// Unsupported feature or parameter value.
    pub const UNSUPPORTED_FEATURE: Self = Self(0x11);
    /// Invalid HCI command parameters.
    pub const INVALID_HCI_COMMAND_PARAMETERS: Self = Self(0x12);
    /// Remote user terminated the connection.
    pub const REMOTE_USER_TERMINATED_CONNECTION: Self = Self(0x13);
    /// Connection terminated by the local host.
    pub const CONNECTION_TERMINATED_BY_LOCAL_HOST: Self = Self(0x16);
    /// Pairing not allowed.
    pub const PAIRING_NOT_ALLOWED: Self = Self(0x18);
    /// Unspecified error.
    pub const UNSPECIFIED_ERROR: Self = Self(0x1f);
    /// Connection failed to be established (synchronization timeout).
    pub const CONNECTION_FAILED_TO_BE_ESTABLISHED: Self = Self(0x20);
    /// Role change not allowed.
    pub const ROLE_CHANGE_NOT_ALLOWED: Self = Self(0x21);
    /// LMP or LL response timeout.
    pub const LMP_OR_LL_RESPONSE_TIMEOUT: Self = Self(0x22);
    /// Link key cannot be changed.
    pub const LINK_KEY_CANNOT_BE_CHANGED: Self = Self(0x26);
    /// Insufficient security.
    pub const INSUFFICIENT_SECURITY: Self = Self(0x2f);
    /// Controller busy.
    pub const CONTROLLER_BUSY: Self = Self(0x3a);

    /// Host-internal: the command did not complete before the timeout.
    ///
    /// This value is synthesized by the host stack and is never sent by a
    /// controller.
    pub const HOST_TIMEOUT: Self = Self(0xfe);

    /// Host-internal: a required HCI event was malformed or out of sequence.
    pub const HOST_PROTOCOL_ERROR: Self = Self(0xfd);

    /// Creates a status from its raw octet.
    pub const fn new(code: u8) -> Self {
        Self(code)
    }

    /// Returns the raw status octet.
    pub const fn raw(self) -> u8 {
        self.0
    }

    /// Returns whether the status is success.
    pub const fn is_success(self) -> bool {
        self.0 == Self::SUCCESS.0
    }

    /// Returns a human-readable name for common status values.
    pub const fn name(self) -> &'static str {
        match self.0 {
            0x00 => "success",
            0x01 => "unknown HCI command",
            0x02 => "unknown connection identifier",
            0x03 => "hardware failure",
            0x04 => "page timeout",
            0x05 => "authentication failure",
            0x06 => "PIN or key missing",
            0x07 => "memory capacity exceeded",
            0x08 => "connection timeout",
            0x09 => "maximum number of connections",
            0x0a => "synchronous connection limit to a device exceeded",
            0x0b => "connection already exists",
            0x0c => "command disallowed",
            0x0d => "connection rejected: limited resources",
            0x0e => "connection rejected: security reasons",
            0x0f => "connection rejected: unacceptable BD_ADDR",
            0x10 => "connection accept timeout exceeded",
            0x11 => "unsupported feature or parameter value",
            0x12 => "invalid HCI command parameters",
            0x13 => "remote user terminated connection",
            0x16 => "connection terminated by local host",
            0x18 => "pairing not allowed",
            0x1f => "unspecified error",
            0x20 => "connection failed to be established",
            0x21 => "role change not allowed",
            0x22 => "LMP or LL response timeout",
            0x26 => "link key cannot be changed",
            0x2f => "insufficient security",
            0x3a => "controller busy",
            0xfd => "host protocol error",
            0xfe => "host command timeout",
            _ => "unknown status",
        }
    }
}

impl fmt::Debug for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Status(0x{:02x}: {})", self.0, self.name())
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opcode_layout_is_correct() {
        assert_eq!(op::RESET, 0x0c03);
        assert_eq!(op::READ_BD_ADDR, 0x1009);
        assert_eq!(op::INQUIRY, 0x0401);
        assert_eq!(op::CREATE_CONNECTION, 0x0405);
        assert_eq!(op::WRITE_SCAN_ENABLE, 0x0c1a);
        assert_eq!(op::WRITE_EXTENDED_INQUIRY_RESPONSE, 0x0c52);
    }

    #[test]
    fn default_event_mask_includes_required_events() {
        let has = |code: u8| EVENT_MASK_DEFAULT & (1u64 << (code - 1)) != 0;
        assert!(has(event_code::COMMAND_COMPLETE));
        assert!(has(event_code::COMMAND_STATUS));
        assert!(has(event_code::NUMBER_OF_COMPLETED_PACKETS));
        assert!(has(event_code::INQUIRY_RESULT_WITH_RSSI));
        assert!(has(event_code::EXTENDED_INQUIRY_RESULT));
        assert!(has(event_code::SIMPLE_PAIRING_COMPLETE));
        assert!(has(event_code::SYNCHRONOUS_CONNECTION_COMPLETE));
        assert!(has(event_code::SYNCHRONOUS_CONNECTION_CHANGED));
        assert!(!has(0x3e));
    }

    #[test]
    fn status_helpers() {
        assert!(Status::SUCCESS.is_success());
        assert!(!Status::PAGE_TIMEOUT.is_success());
        assert_eq!(Status::PAGE_TIMEOUT.raw(), 0x04);
        assert_eq!(Status::CONNECTION_FAILED_TO_BE_ESTABLISHED.raw(), 0x20);
        assert_eq!(
            Status::CONNECTION_FAILED_TO_BE_ESTABLISHED.name(),
            "connection failed to be established"
        );
    }
}
