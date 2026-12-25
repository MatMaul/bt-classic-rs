//! HCI constants: opcodes, event codes, status values, and event masks.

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
    /// Vendor-specific commands.
    pub const VENDOR: u8 = 0x3f;
}

/// Builds an HCI opcode from an Opcode Group Field and Opcode Command Field.
#[must_use]
pub const fn opcode(ogf: u8, ocf: u16) -> u16 {
    ((ogf as u16) << 10) | (ocf & 0x03ff)
}

/// Controller manufacturer identifiers relevant to initialization.
pub mod manufacturer {
    /// Broadcom Corporation.
    pub const BROADCOM: u16 = 0x000f;
    /// Cypress Semiconductor Corporation.
    pub const CYPRESS: u16 = 0x0131;
    /// Infineon Technologies AG.
    pub const INFINEON: u16 = 0x0009;
}

/// Opcodes implemented by this core.
pub mod op {
    use super::{ogf, opcode};

    // Controller and Baseband.
    /// The `Set Event Mask` command opcode.
    pub const SET_EVENT_MASK: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0001);
    /// The `Reset` command opcode.
    pub const RESET: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0003);
    /// The `Write Local Name` command opcode.
    pub const WRITE_LOCAL_NAME: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0013);
    /// The `Write Connection Accept Timeout` command opcode.
    pub const WRITE_CONNECTION_ACCEPT_TIMEOUT: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0016);
    /// The `Write Page Timeout` command opcode.
    pub const WRITE_PAGE_TIMEOUT: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0018);
    /// The `Write Scan Enable` command opcode.
    pub const WRITE_SCAN_ENABLE: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x001a);
    /// The `Write Page Scan Activity` command opcode.
    pub const WRITE_PAGE_SCAN_ACTIVITY: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x001c);
    /// The `Write Inquiry Scan Activity` command opcode.
    pub const WRITE_INQUIRY_SCAN_ACTIVITY: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x001e);
    /// The `Write Authentication Enable` command opcode.
    pub const WRITE_AUTHENTICATION_ENABLE: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0020);
    /// The `Write Class of Device` command opcode.
    pub const WRITE_CLASS_OF_DEVICE: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0024);
    /// The `Read Voice Setting` command opcode.
    pub const READ_VOICE_SETTING: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0025);
    /// The `Write Voice Setting` command opcode.
    pub const WRITE_VOICE_SETTING: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0026);
    /// The `Write Synchronous Flow Control Enable` command opcode.
    pub const WRITE_SYNCHRONOUS_FLOW_CONTROL_ENABLE: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x002f);
    /// The `Set Controller to Host Flow Control` command opcode.
    pub const SET_CONTROLLER_TO_HOST_FLOW_CONTROL: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0031);
    /// The `Host Buffer Size` command opcode.
    pub const HOST_BUFFER_SIZE: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0033);
    /// The `Host Number Of Completed Packets` command opcode.
    pub const HOST_NUMBER_OF_COMPLETED_PACKETS: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0035);
    /// The `Write Link Supervision Timeout` command opcode.
    pub const WRITE_LINK_SUPERVISION_TIMEOUT: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0037);
    /// The `Write Inquiry Scan Type` command opcode.
    pub const WRITE_INQUIRY_SCAN_TYPE: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0043);
    /// The `Write Inquiry Mode` command opcode.
    pub const WRITE_INQUIRY_MODE: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0045);
    /// The `Write Page Scan Type` command opcode.
    pub const WRITE_PAGE_SCAN_TYPE: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0047);
    /// The `Write Extended Inquiry Response` command opcode.
    pub const WRITE_EXTENDED_INQUIRY_RESPONSE: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0052);
    /// The `Write Simple Pairing Mode` command opcode.
    pub const WRITE_SIMPLE_PAIRING_MODE: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0056);
    /// The `Set Event Mask Page 2` command opcode.
    pub const SET_EVENT_MASK_PAGE_2: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x0063);
    /// The `Write Secure Connections Host Support` command opcode.
    pub const WRITE_SECURE_CONNECTIONS_HOST_SUPPORT: u16 = opcode(ogf::CONTROLLER_BASEBAND, 0x007a);

    // Vendor-specific (Broadcom/Cypress/Infineon).
    /// The `Write_SCO_PCM_Int_Param` vendor command opcode.
    ///
    /// Selects whether the controller routes synchronous audio over its PCM/I2S
    /// interface or over the HCI transport.
    ///
    /// This command is defined by the Broadcom/Cypress/Infineon vendor HCI
    /// extensions, not by the Core specification (OGF `0x3F` is reserved for
    /// vendor commands). The 5-octet parameter layout comes from that vendor
    /// definition, as mirrored in BlueZ (`monitor/broadcom.c`,
    /// `write_sco_pcm_int_param_cmd`) and BTstack (`src/hci_cmd.c`,
    /// `hci_bcm_write_sco_pcm_int`). There is no Core 6.3 text to verify it
    /// against.
    pub const WRITE_SCO_PCM_INT_PARAM: u16 = opcode(ogf::VENDOR, 0x001c);

    // Informational Parameters.
    /// The `Read Local Version Information` command opcode.
    pub const READ_LOCAL_VERSION_INFORMATION: u16 = opcode(ogf::INFO_PARAMETERS, 0x0001);
    /// The `Read Local Supported Commands` command opcode (OCF `0x0002`, Vol 4
    /// Part E §7.4.2).
    pub const READ_LOCAL_SUPPORTED_COMMANDS: u16 = opcode(ogf::INFO_PARAMETERS, 0x0002);
    /// The `Read Local Supported Features` command opcode.
    pub const READ_LOCAL_SUPPORTED_FEATURES: u16 = opcode(ogf::INFO_PARAMETERS, 0x0003);
    /// The `Read Local Extended Features` command opcode (OCF `0x0004`, Vol 4
    /// Part E §7.4.4).
    pub const READ_LOCAL_EXTENDED_FEATURES: u16 = opcode(ogf::INFO_PARAMETERS, 0x0004);
    /// The `Read Buffer Size` command opcode.
    pub const READ_BUFFER_SIZE: u16 = opcode(ogf::INFO_PARAMETERS, 0x0005);
    /// The `Read Bd Addr` command opcode.
    pub const READ_BD_ADDR: u16 = opcode(ogf::INFO_PARAMETERS, 0x0009);

    // Link Control.
    /// The `Inquiry` command opcode.
    pub const INQUIRY: u16 = opcode(ogf::LINK_CONTROL, 0x0001);
    /// The `Inquiry Cancel` command opcode.
    pub const INQUIRY_CANCEL: u16 = opcode(ogf::LINK_CONTROL, 0x0002);
    /// The `Create Connection` command opcode.
    pub const CREATE_CONNECTION: u16 = opcode(ogf::LINK_CONTROL, 0x0005);
    /// The `Disconnect` command opcode.
    pub const DISCONNECT: u16 = opcode(ogf::LINK_CONTROL, 0x0006);
    /// The `Change Connection Packet Type` command opcode (OCF `0x000F`, Vol 4
    /// Part E §7.1.14).
    pub const CHANGE_CONNECTION_PACKET_TYPE: u16 = opcode(ogf::LINK_CONTROL, 0x000f);
    /// The `Create Connection Cancel` command opcode.
    pub const CREATE_CONNECTION_CANCEL: u16 = opcode(ogf::LINK_CONTROL, 0x0008);
    /// The `Accept Connection Request` command opcode.
    pub const ACCEPT_CONNECTION_REQUEST: u16 = opcode(ogf::LINK_CONTROL, 0x0009);
    /// The `Reject Connection Request` command opcode.
    pub const REJECT_CONNECTION_REQUEST: u16 = opcode(ogf::LINK_CONTROL, 0x000a);
    /// The `Setup Synchronous Connection` command opcode.
    pub const SETUP_SYNCHRONOUS_CONNECTION: u16 = opcode(ogf::LINK_CONTROL, 0x0028);
    /// The `Accept Synchronous Connection Request` command opcode.
    pub const ACCEPT_SYNCHRONOUS_CONNECTION_REQUEST: u16 = opcode(ogf::LINK_CONTROL, 0x0029);
    /// The `Reject Synchronous Connection Request` command opcode.
    pub const REJECT_SYNCHRONOUS_CONNECTION_REQUEST: u16 = opcode(ogf::LINK_CONTROL, 0x002a);
    /// The `Enhanced Setup Synchronous Connection` command opcode.
    pub const ENHANCED_SETUP_SYNCHRONOUS_CONNECTION: u16 = opcode(ogf::LINK_CONTROL, 0x003d);
    /// The `Enhanced Accept Synchronous Connection Request` command opcode.
    pub const ENHANCED_ACCEPT_SYNCHRONOUS_CONNECTION_REQUEST: u16 =
        opcode(ogf::LINK_CONTROL, 0x003e);
    /// The `Link Key Request Reply` command opcode.
    pub const LINK_KEY_REQUEST_REPLY: u16 = opcode(ogf::LINK_CONTROL, 0x000b);
    /// The `Link Key Request Negative Reply` command opcode.
    pub const LINK_KEY_REQUEST_NEGATIVE_REPLY: u16 = opcode(ogf::LINK_CONTROL, 0x000c);
    /// The `PIN Code Request Reply` command opcode.
    pub const PIN_CODE_REQUEST_REPLY: u16 = opcode(ogf::LINK_CONTROL, 0x000d);
    /// The `PIN Code Request Negative Reply` command opcode.
    pub const PIN_CODE_REQUEST_NEGATIVE_REPLY: u16 = opcode(ogf::LINK_CONTROL, 0x000e);
    /// The `Authentication Requested` command opcode.
    pub const AUTHENTICATION_REQUESTED: u16 = opcode(ogf::LINK_CONTROL, 0x0011);
    /// The `Set Connection Encryption` command opcode.
    pub const SET_CONNECTION_ENCRYPTION: u16 = opcode(ogf::LINK_CONTROL, 0x0013);
    /// The `Remote Name Request` command opcode.
    pub const REMOTE_NAME_REQUEST: u16 = opcode(ogf::LINK_CONTROL, 0x0019);
    /// The `Remote Name Request Cancel` command opcode.
    pub const REMOTE_NAME_REQUEST_CANCEL: u16 = opcode(ogf::LINK_CONTROL, 0x001a);
    /// The `Read Remote Supported Features` command opcode.
    pub const READ_REMOTE_SUPPORTED_FEATURES: u16 = opcode(ogf::LINK_CONTROL, 0x001b);
    /// The `Read Remote Extended Features` command opcode.
    pub const READ_REMOTE_EXTENDED_FEATURES: u16 = opcode(ogf::LINK_CONTROL, 0x001c);
    /// The `Read Remote Version Information` command opcode.
    pub const READ_REMOTE_VERSION_INFORMATION: u16 = opcode(ogf::LINK_CONTROL, 0x001d);
    /// The `Read Clock Offset` command opcode.
    pub const READ_CLOCK_OFFSET: u16 = opcode(ogf::LINK_CONTROL, 0x001f);
    /// The `IO Capability Request Reply` command opcode.
    pub const IO_CAPABILITY_REQUEST_REPLY: u16 = opcode(ogf::LINK_CONTROL, 0x002b);
    /// The `User Confirmation Request Reply` command opcode.
    pub const USER_CONFIRMATION_REQUEST_REPLY: u16 = opcode(ogf::LINK_CONTROL, 0x002c);
    /// The `User Confirmation Request Negative Reply` command opcode.
    pub const USER_CONFIRMATION_REQUEST_NEGATIVE_REPLY: u16 = opcode(ogf::LINK_CONTROL, 0x002d);
    /// The `User Passkey Request Reply` command opcode.
    pub const USER_PASSKEY_REQUEST_REPLY: u16 = opcode(ogf::LINK_CONTROL, 0x002e);
    /// The `User Passkey Request Negative Reply` command opcode.
    pub const USER_PASSKEY_REQUEST_NEGATIVE_REPLY: u16 = opcode(ogf::LINK_CONTROL, 0x002f);
    /// The `Remote OOB Data Request Reply` command opcode.
    pub const REMOTE_OOB_DATA_REQUEST_REPLY: u16 = opcode(ogf::LINK_CONTROL, 0x0030);
    /// The `Remote OOB Data Request Negative Reply` command opcode.
    pub const REMOTE_OOB_DATA_REQUEST_NEGATIVE_REPLY: u16 = opcode(ogf::LINK_CONTROL, 0x0033);
    /// The `Remote OOB Extended Data Request Reply` command opcode (OCF
    /// `0x0045`, Vol 4 Part E §7.1.53).
    pub const REMOTE_OOB_EXTENDED_DATA_REQUEST_REPLY: u16 = opcode(ogf::LINK_CONTROL, 0x0045);
    /// The `IO Capability Request Negative Reply` command opcode.
    pub const IO_CAPABILITY_REQUEST_NEGATIVE_REPLY: u16 = opcode(ogf::LINK_CONTROL, 0x0034);

    // Status Parameters.
    /// The `Read Encryption Key Size` command opcode (OCF `0x0008`, Vol 4 Part E
    /// §7.5.7).
    pub const READ_ENCRYPTION_KEY_SIZE: u16 = opcode(ogf::STATUS_PARAMETERS, 0x0008);

    // Link Policy.
    /// The `Role Discovery` command opcode.
    pub const ROLE_DISCOVERY: u16 = opcode(ogf::LINK_POLICY, 0x0009);
}

/// HCI event codes implemented or recognized by the core.
pub mod event_code {
    /// The `Inquiry Complete` event code.
    pub const INQUIRY_COMPLETE: u8 = 0x01;
    /// The `Inquiry Result` event code.
    pub const INQUIRY_RESULT: u8 = 0x02;
    /// The `Connection Complete` event code.
    pub const CONNECTION_COMPLETE: u8 = 0x03;
    /// The `Connection Request` event code.
    pub const CONNECTION_REQUEST: u8 = 0x04;
    /// The `Disconnection Complete` event code.
    pub const DISCONNECTION_COMPLETE: u8 = 0x05;
    /// The `Authentication Complete` event code.
    pub const AUTHENTICATION_COMPLETE: u8 = 0x06;
    /// The `Remote Name Request Complete` event code.
    pub const REMOTE_NAME_REQUEST_COMPLETE: u8 = 0x07;
    /// The `Encryption Change` event code.
    pub const ENCRYPTION_CHANGE: u8 = 0x08;
    /// The `Read Remote Supported Features Complete` event code.
    pub const READ_REMOTE_SUPPORTED_FEATURES_COMPLETE: u8 = 0x0b;
    /// The `Read Remote Version Information Complete` event code.
    pub const READ_REMOTE_VERSION_INFORMATION_COMPLETE: u8 = 0x0c;
    /// The `Command Complete` event code.
    pub const COMMAND_COMPLETE: u8 = 0x0e;
    /// The `Command Status` event code.
    pub const COMMAND_STATUS: u8 = 0x0f;
    /// The `Hardware Error` event code.
    pub const HARDWARE_ERROR: u8 = 0x10;
    /// The `Flush Occurred` event code.
    pub const FLUSH_OCCURRED: u8 = 0x11;
    /// The `Role Change` event code.
    pub const ROLE_CHANGE: u8 = 0x12;
    /// The `Number of Completed Packets` event code.
    pub const NUMBER_OF_COMPLETED_PACKETS: u8 = 0x13;
    /// The `Synchronous Connection Complete` event code.
    pub const SYNCHRONOUS_CONNECTION_COMPLETE: u8 = 0x2c;
    /// The `Synchronous Connection Changed` event code.
    pub const SYNCHRONOUS_CONNECTION_CHANGED: u8 = 0x2d;
    /// The `PIN Code Request` event code.
    pub const PIN_CODE_REQUEST: u8 = 0x16;
    /// The `Link Key Request` event code.
    pub const LINK_KEY_REQUEST: u8 = 0x17;
    /// The `Link Key Notification` event code.
    pub const LINK_KEY_NOTIFICATION: u8 = 0x18;
    /// The `Data Buffer Overflow` event code.
    pub const DATA_BUFFER_OVERFLOW: u8 = 0x1a;
    /// The `Connection Packet Type Changed` event code (Vol 4 Part E §7.7.29).
    pub const CONNECTION_PACKET_TYPE_CHANGED: u8 = 0x1d;
    /// The `Page Scan Repetition Mode Change` event code.
    pub const PAGE_SCAN_REPETITION_MODE_CHANGE: u8 = 0x20;
    /// The `Inquiry Result with RSSI` event code.
    pub const INQUIRY_RESULT_WITH_RSSI: u8 = 0x22;
    /// The `Read Remote Extended Features Complete` event code.
    pub const READ_REMOTE_EXTENDED_FEATURES_COMPLETE: u8 = 0x23;
    /// The `Extended Inquiry Result` event code.
    pub const EXTENDED_INQUIRY_RESULT: u8 = 0x2f;
    /// The `IO Capability Request` event code.
    pub const IO_CAPABILITY_REQUEST: u8 = 0x31;
    /// The `IO Capability Response` event code.
    pub const IO_CAPABILITY_RESPONSE: u8 = 0x32;
    /// The `User Confirmation Request` event code.
    pub const USER_CONFIRMATION_REQUEST: u8 = 0x33;
    /// The `User Passkey Request` event code.
    pub const USER_PASSKEY_REQUEST: u8 = 0x34;
    /// The `Remote OOB Data Request` event code.
    pub const REMOTE_OOB_DATA_REQUEST: u8 = 0x35;
    /// The `Simple Pairing Complete` event code.
    pub const SIMPLE_PAIRING_COMPLETE: u8 = 0x36;
    /// The `User Passkey Notification` event code.
    pub const USER_PASSKEY_NOTIFICATION: u8 = 0x3b;
    /// The `Keypress Notification` event code.
    pub const KEYPRESS_NOTIFICATION: u8 = 0x3c;
    /// The `Encryption Change V2` event code.
    pub const ENCRYPTION_CHANGE_V2: u8 = 0x59;
}

const fn event_bit(code: u8) -> u64 {
    1u64 << (code - 1)
}

/// Default page-0 event mask.
///
/// Bit `n` enables the event with code `n + 1`. The mask contains exactly the
/// page-0 events the host stack parses, so the controller is not asked to
/// deliver events that would be discarded. The removed Page Scan Mode Change
/// event (`0x1F`, bit 30) is deliberately excluded.
pub const EVENT_MASK_DEFAULT: u64 = event_bit(event_code::INQUIRY_COMPLETE)
    | event_bit(event_code::INQUIRY_RESULT)
    | event_bit(event_code::CONNECTION_COMPLETE)
    | event_bit(event_code::CONNECTION_REQUEST)
    | event_bit(event_code::DISCONNECTION_COMPLETE)
    | event_bit(event_code::AUTHENTICATION_COMPLETE)
    | event_bit(event_code::REMOTE_NAME_REQUEST_COMPLETE)
    | event_bit(event_code::ENCRYPTION_CHANGE)
    | event_bit(event_code::READ_REMOTE_SUPPORTED_FEATURES_COMPLETE)
    | event_bit(event_code::READ_REMOTE_VERSION_INFORMATION_COMPLETE)
    | event_bit(event_code::COMMAND_COMPLETE)
    | event_bit(event_code::COMMAND_STATUS)
    | event_bit(event_code::HARDWARE_ERROR)
    | event_bit(event_code::FLUSH_OCCURRED)
    | event_bit(event_code::ROLE_CHANGE)
    | event_bit(event_code::NUMBER_OF_COMPLETED_PACKETS)
    | event_bit(event_code::PIN_CODE_REQUEST)
    | event_bit(event_code::LINK_KEY_REQUEST)
    | event_bit(event_code::LINK_KEY_NOTIFICATION)
    | event_bit(event_code::DATA_BUFFER_OVERFLOW)
    | event_bit(event_code::CONNECTION_PACKET_TYPE_CHANGED)
    | event_bit(event_code::PAGE_SCAN_REPETITION_MODE_CHANGE)
    | event_bit(event_code::INQUIRY_RESULT_WITH_RSSI)
    | event_bit(event_code::READ_REMOTE_EXTENDED_FEATURES_COMPLETE)
    | event_bit(event_code::SYNCHRONOUS_CONNECTION_COMPLETE)
    | event_bit(event_code::SYNCHRONOUS_CONNECTION_CHANGED)
    | event_bit(event_code::EXTENDED_INQUIRY_RESULT)
    | event_bit(event_code::IO_CAPABILITY_REQUEST)
    | event_bit(event_code::IO_CAPABILITY_RESPONSE)
    | event_bit(event_code::USER_CONFIRMATION_REQUEST)
    | event_bit(event_code::USER_PASSKEY_REQUEST)
    | event_bit(event_code::REMOTE_OOB_DATA_REQUEST)
    | event_bit(event_code::SIMPLE_PAIRING_COMPLETE)
    | event_bit(event_code::USER_PASSKEY_NOTIFICATION)
    | event_bit(event_code::KEYPRESS_NOTIFICATION);

/// Default page-2 event mask.
///
/// Enables Encryption Change (v2), whose event code is `0x59` and whose page-2
/// bit is `0x19`.
pub const EVENT_MASK_PAGE_2_DEFAULT: u64 = 1u64 << 0x19;

/// An HCI status or error code.
#[derive(
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
    derive_more::Debug,
    derive_more::Display,
)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[debug("Status(0x{:02x}: {})", _0, self.name())]
#[display("{}", self.name())]
pub struct Status(u8);

/// Defines the assigned HCI status codes once as constants on [`Status`].
///
/// Command-specific reason wrappers only mirror the codes their command
/// permits, so they define their own subsets below.
macro_rules! wire_statuses {
    ($($(#[$doc:meta])* $name:ident = $value:literal;)*) => {
        impl Status {
            $($(#[$doc])* pub const $name: Self = Self($value);)*
        }
    };
}

wire_statuses! {
    /// Success.
    SUCCESS = 0x00;
    /// Unknown HCI command.
    UNKNOWN_HCI_COMMAND = 0x01;
    /// Unknown connection identifier.
    UNKNOWN_CONNECTION_IDENTIFIER = 0x02;
    /// Hardware failure.
    HARDWARE_FAILURE = 0x03;
    /// Page timeout.
    PAGE_TIMEOUT = 0x04;
    /// Authentication failure.
    AUTHENTICATION_FAILURE = 0x05;
    /// PIN or key missing.
    PIN_OR_KEY_MISSING = 0x06;
    /// Memory capacity exceeded.
    MEMORY_CAPACITY_EXCEEDED = 0x07;
    /// Connection timeout.
    CONNECTION_TIMEOUT = 0x08;
    /// Connection limit exceeded.
    CONNECTION_LIMIT_EXCEEDED = 0x09;
    /// Synchronous connection limit to a device exceeded.
    SYNCHRONOUS_CONNECTION_LIMIT_TO_DEVICE_EXCEEDED = 0x0a;
    /// Connection already exists.
    CONNECTION_ALREADY_EXISTS = 0x0b;
    /// Command disallowed.
    COMMAND_DISALLOWED = 0x0c;
    /// Rejected due to limited resources.
    REJECTED_DUE_TO_LIMITED_RESOURCES = 0x0d;
    /// Rejected due to security reasons.
    REJECTED_DUE_TO_SECURITY_REASONS = 0x0e;
    /// Rejected due to an unacceptable BD_ADDR.
    REJECTED_DUE_TO_UNACCEPTABLE_BD_ADDR = 0x0f;
    /// Connection accept timeout exceeded.
    CONNECTION_ACCEPT_TIMEOUT_EXCEEDED = 0x10;
    /// Unsupported feature or parameter value.
    UNSUPPORTED_FEATURE = 0x11;
    /// Invalid HCI command parameters.
    INVALID_HCI_COMMAND_PARAMETERS = 0x12;
    /// Remote user terminated the connection.
    REMOTE_USER_TERMINATED_CONNECTION = 0x13;
    /// Remote device terminated the connection due to low resources.
    REMOTE_DEVICE_TERMINATED_CONNECTION_LOW_RESOURCES = 0x14;
    /// Remote device terminated the connection due to power off.
    REMOTE_DEVICE_TERMINATED_CONNECTION_POWER_OFF = 0x15;
    /// Connection terminated by the local host.
    CONNECTION_TERMINATED_BY_LOCAL_HOST = 0x16;
    /// Repeated attempts.
    REPEATED_ATTEMPTS = 0x17;
    /// Pairing not allowed.
    PAIRING_NOT_ALLOWED = 0x18;
    /// Unknown LMP PDU.
    UNKNOWN_LMP_PDU = 0x19;
    /// Unsupported remote feature.
    UNSUPPORTED_REMOTE_FEATURE = 0x1a;
    /// SCO offset rejected.
    SCO_OFFSET_REJECTED = 0x1b;
    /// SCO interval rejected.
    SCO_INTERVAL_REJECTED = 0x1c;
    /// SCO air mode rejected.
    SCO_AIR_MODE_REJECTED = 0x1d;
    /// Invalid LMP parameters / invalid LL parameters.
    INVALID_LMP_PARAMETERS = 0x1e;
    /// Unspecified error.
    UNSPECIFIED_ERROR = 0x1f;
    /// Unsupported LMP parameter value / unsupported LL parameter value.
    UNSUPPORTED_LMP_PARAMETER_VALUE = 0x20;
    /// Role change not allowed.
    ROLE_CHANGE_NOT_ALLOWED = 0x21;
    /// LMP response timeout / LL response timeout.
    LMP_OR_LL_RESPONSE_TIMEOUT = 0x22;
    /// LMP error transaction collision / LL procedure collision.
    LMP_ERROR_TRANSACTION_COLLISION = 0x23;
    /// LMP PDU not allowed.
    LMP_PDU_NOT_ALLOWED = 0x24;
    /// Encryption mode not acceptable.
    ENCRYPTION_MODE_NOT_ACCEPTABLE = 0x25;
    /// Link key cannot be changed.
    LINK_KEY_CANNOT_BE_CHANGED = 0x26;
    /// Requested QoS not supported.
    REQUESTED_QOS_NOT_SUPPORTED = 0x27;
    /// Instant passed.
    INSTANT_PASSED = 0x28;
    /// Pairing with unit key not supported.
    PAIRING_WITH_UNIT_KEY_NOT_SUPPORTED = 0x29;
    /// Different transaction collision.
    DIFFERENT_TRANSACTION_COLLISION = 0x2a;
    /// QoS unacceptable parameter.
    QOS_UNACCEPTABLE_PARAMETER = 0x2c;
    /// QoS rejected.
    QOS_REJECTED = 0x2d;
    /// Channel assessment not supported.
    CHANNEL_ASSESSMENT_NOT_SUPPORTED = 0x2e;
    /// Insufficient security.
    INSUFFICIENT_SECURITY = 0x2f;
    /// Parameter out of mandatory range.
    PARAMETER_OUT_OF_MANDATORY_RANGE = 0x30;
    /// Role switch pending.
    ROLE_SWITCH_PENDING = 0x32;
    /// Reserved slot violation.
    RESERVED_SLOT_VIOLATION = 0x34;
    /// Role switch failed.
    ROLE_SWITCH_FAILED = 0x35;
    /// Extended inquiry response too large.
    EXTENDED_INQUIRY_RESPONSE_TOO_LARGE = 0x36;
    /// Secure simple pairing not supported by host.
    SECURE_SIMPLE_PAIRING_NOT_SUPPORTED_BY_HOST = 0x37;
    /// Host busy - pairing.
    HOST_BUSY_PAIRING = 0x38;
    /// Rejected due to no suitable channel found.
    REJECTED_DUE_TO_NO_SUITABLE_CHANNEL_FOUND = 0x39;
    /// Controller busy.
    CONTROLLER_BUSY = 0x3a;
    /// Unacceptable connection parameters.
    UNACCEPTABLE_CONNECTION_PARAMETERS = 0x3b;
    /// Advertising timeout.
    ADVERTISING_TIMEOUT = 0x3c;
    /// Connection terminated due to MIC failure.
    CONNECTION_TERMINATED_DUE_TO_MIC_FAILURE = 0x3d;
    /// Connection failed to be established / synchronization timeout.
    CONNECTION_FAILED_TO_BE_ESTABLISHED = 0x3e;
    /// Coarse clock adjustment rejected but will try to adjust using clock dragging.
    COARSE_CLOCK_ADJUSTMENT_REJECTED = 0x40;
    /// Type0 submap not defined.
    TYPE0_SUBMAP_NOT_DEFINED = 0x41;
    /// Unknown advertising identifier.
    UNKNOWN_ADVERTISING_IDENTIFIER = 0x42;
    /// Limit reached.
    LIMIT_REACHED = 0x43;
    /// Operation cancelled by host.
    OPERATION_CANCELLED_BY_HOST = 0x44;
    /// Packet too long.
    PACKET_TOO_LONG = 0x45;
    /// Too late.
    TOO_LATE = 0x46;
    /// Too early.
    TOO_EARLY = 0x47;
    /// Insufficient channels.
    INSUFFICIENT_CHANNELS = 0x48;
}

impl Status {
    /// Host-internal: the command did not complete before the timeout, or was
    /// abandoned by the host before reaching the controller.
    ///
    /// This value is synthesized by the host stack and is never sent by a
    /// controller.
    pub const HOST_TIMEOUT: Self = Self(0xfe);

    /// Host-internal: a required HCI event was malformed or out of sequence.
    pub const HOST_PROTOCOL_ERROR: Self = Self(0xfd);

    /// Host-internal: an L2CAP channel was closed because the application did
    /// not consume received SDUs in time.
    ///
    /// The BR/EDR core reports this after its L2CAP receive overrun limit is
    /// exceeded (Vol 3 Part A §7.6).
    pub const HOST_RX_OVERRUN: Self = Self(0xfc);

    /// Creates a status from its raw octet.
    #[must_use]
    pub const fn new(code: u8) -> Self {
        Self(code)
    }

    /// Returns the raw status octet.
    #[must_use]
    pub const fn raw(self) -> u8 {
        self.0
    }

    /// Returns whether the status is success.
    #[must_use]
    pub const fn is_success(self) -> bool {
        self.0 == Self::SUCCESS.0
    }

    /// Returns whether this is a host-synthesized value.
    ///
    /// [`Self::HOST_TIMEOUT`], [`Self::HOST_PROTOCOL_ERROR`], and
    /// [`Self::HOST_RX_OVERRUN`] are produced by the host stack to report local
    /// failures. They are not assigned HCI error codes and must never be sent to
    /// a controller, for example as a disconnect or reject reason.
    #[must_use]
    pub const fn is_host_internal(self) -> bool {
        self.0 == Self::HOST_TIMEOUT.0
            || self.0 == Self::HOST_PROTOCOL_ERROR.0
            || self.0 == Self::HOST_RX_OVERRUN.0
    }

    /// Returns a human-readable name for common status values.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::SUCCESS => "success",
            Self::UNKNOWN_HCI_COMMAND => "unknown HCI command",
            Self::UNKNOWN_CONNECTION_IDENTIFIER => "unknown connection identifier",
            Self::HARDWARE_FAILURE => "hardware failure",
            Self::PAGE_TIMEOUT => "page timeout",
            Self::AUTHENTICATION_FAILURE => "authentication failure",
            Self::PIN_OR_KEY_MISSING => "PIN or key missing",
            Self::MEMORY_CAPACITY_EXCEEDED => "memory capacity exceeded",
            Self::CONNECTION_TIMEOUT => "connection timeout",
            Self::CONNECTION_LIMIT_EXCEEDED => "connection limit exceeded",
            Self::SYNCHRONOUS_CONNECTION_LIMIT_TO_DEVICE_EXCEEDED => {
                "synchronous connection limit to a device exceeded"
            }
            Self::CONNECTION_ALREADY_EXISTS => "connection already exists",
            Self::COMMAND_DISALLOWED => "command disallowed",
            Self::REJECTED_DUE_TO_LIMITED_RESOURCES => "rejected due to limited resources",
            Self::REJECTED_DUE_TO_SECURITY_REASONS => "rejected due to security reasons",
            Self::REJECTED_DUE_TO_UNACCEPTABLE_BD_ADDR => "rejected due to unacceptable BD_ADDR",
            Self::CONNECTION_ACCEPT_TIMEOUT_EXCEEDED => "connection accept timeout exceeded",
            Self::UNSUPPORTED_FEATURE => "unsupported feature or parameter value",
            Self::INVALID_HCI_COMMAND_PARAMETERS => "invalid HCI command parameters",
            Self::REMOTE_USER_TERMINATED_CONNECTION => "remote user terminated connection",
            Self::REMOTE_DEVICE_TERMINATED_CONNECTION_LOW_RESOURCES => {
                "remote device terminated connection due to low resources"
            }
            Self::REMOTE_DEVICE_TERMINATED_CONNECTION_POWER_OFF => {
                "remote device terminated connection due to power off"
            }
            Self::CONNECTION_TERMINATED_BY_LOCAL_HOST => "connection terminated by local host",
            Self::REPEATED_ATTEMPTS => "repeated attempts",
            Self::PAIRING_NOT_ALLOWED => "pairing not allowed",
            Self::UNKNOWN_LMP_PDU => "unknown LMP PDU",
            Self::UNSUPPORTED_REMOTE_FEATURE => "unsupported remote feature",
            Self::SCO_OFFSET_REJECTED => "SCO offset rejected",
            Self::SCO_INTERVAL_REJECTED => "SCO interval rejected",
            Self::SCO_AIR_MODE_REJECTED => "SCO air mode rejected",
            Self::INVALID_LMP_PARAMETERS => "invalid LMP parameters / invalid LL parameters",
            Self::UNSPECIFIED_ERROR => "unspecified error",
            Self::UNSUPPORTED_LMP_PARAMETER_VALUE => {
                "unsupported LMP parameter value / unsupported LL parameter value"
            }
            Self::ROLE_CHANGE_NOT_ALLOWED => "role change not allowed",
            Self::LMP_OR_LL_RESPONSE_TIMEOUT => "LMP response timeout / LL response timeout",
            Self::LMP_ERROR_TRANSACTION_COLLISION => {
                "LMP error transaction collision / LL procedure collision"
            }
            Self::LMP_PDU_NOT_ALLOWED => "LMP PDU not allowed",
            Self::ENCRYPTION_MODE_NOT_ACCEPTABLE => "encryption mode not acceptable",
            Self::LINK_KEY_CANNOT_BE_CHANGED => "link key cannot be changed",
            Self::REQUESTED_QOS_NOT_SUPPORTED => "requested QoS not supported",
            Self::INSTANT_PASSED => "instant passed",
            Self::PAIRING_WITH_UNIT_KEY_NOT_SUPPORTED => "pairing with unit key not supported",
            Self::DIFFERENT_TRANSACTION_COLLISION => "different transaction collision",
            Self::QOS_UNACCEPTABLE_PARAMETER => "QoS unacceptable parameter",
            Self::QOS_REJECTED => "QoS rejected",
            Self::CHANNEL_ASSESSMENT_NOT_SUPPORTED => "channel assessment not supported",
            Self::INSUFFICIENT_SECURITY => "insufficient security",
            Self::PARAMETER_OUT_OF_MANDATORY_RANGE => "parameter out of mandatory range",
            Self::ROLE_SWITCH_PENDING => "role switch pending",
            Self::RESERVED_SLOT_VIOLATION => "reserved slot violation",
            Self::ROLE_SWITCH_FAILED => "role switch failed",
            Self::EXTENDED_INQUIRY_RESPONSE_TOO_LARGE => "extended inquiry response too large",
            Self::SECURE_SIMPLE_PAIRING_NOT_SUPPORTED_BY_HOST => {
                "secure simple pairing not supported by host"
            }
            Self::HOST_BUSY_PAIRING => "host busy - pairing",
            Self::REJECTED_DUE_TO_NO_SUITABLE_CHANNEL_FOUND => {
                "rejected due to no suitable channel found"
            }
            Self::CONTROLLER_BUSY => "controller busy",
            Self::UNACCEPTABLE_CONNECTION_PARAMETERS => "unacceptable connection parameters",
            Self::ADVERTISING_TIMEOUT => "advertising timeout",
            Self::CONNECTION_TERMINATED_DUE_TO_MIC_FAILURE => {
                "connection terminated due to MIC failure"
            }
            Self::CONNECTION_FAILED_TO_BE_ESTABLISHED => {
                "connection failed to be established / synchronization timeout"
            }
            Self::COARSE_CLOCK_ADJUSTMENT_REJECTED => {
                "coarse clock adjustment rejected but will try to adjust using clock dragging"
            }
            Self::TYPE0_SUBMAP_NOT_DEFINED => "type0 submap not defined",
            Self::UNKNOWN_ADVERTISING_IDENTIFIER => "unknown advertising identifier",
            Self::LIMIT_REACHED => "limit reached",
            Self::OPERATION_CANCELLED_BY_HOST => "operation cancelled by host",
            Self::PACKET_TOO_LONG => "packet too long",
            Self::TOO_LATE => "too late",
            Self::TOO_EARLY => "too early",
            Self::INSUFFICIENT_CHANNELS => "insufficient channels",
            Self::HOST_PROTOCOL_ERROR => "host protocol error",
            Self::HOST_RX_OVERRUN => "host L2CAP receive overrun",
            Self::HOST_TIMEOUT => "host command timeout",
            _ => "unspecified error",
        }
    }
}

/// Defines a validated reason parameter for one HCI command.
///
macro_rules! reason_type {
    (
        $(#[$meta:meta])*
        $name:ident,
        $debug:literal,
        $code:ident,
        $allowed:expr
    ) => {
        $(#[$meta])*
        #[derive(
            Clone,
            Copy,
            PartialEq,
            Eq,
            Hash,
            PartialOrd,
            Ord,
            derive_more::Debug,
            derive_more::Display,
        )]
        #[cfg_attr(feature = "defmt", derive(defmt::Format))]
        #[debug($debug, _0.raw(), _0.name())]
        #[display("{}", _0.name())]
        pub struct $name(Status);

        impl $name {
            /// Creates a reason from its raw octet.
            ///
            /// Returns `None` when the Core specification does not permit the
            /// code in this command's Reason parameter, including `Success`
            /// (`0x00`) and the host-synthesized status sentinels.
            #[must_use]
            pub const fn new(code: u8) -> Option<Self> {
                let $code = code;
                if $allowed {
                    Some(Self(Status::new(code)))
                } else {
                    None
                }
            }

            /// Converts a controller status into a reason for this command.
            ///
            /// Returns `None` when the code is not permitted in the command's
            /// Reason parameter.
            #[must_use]
            pub const fn from_status(status: Status) -> Option<Self> {
                let $code = status.raw();
                if $allowed {
                    Some(Self(status))
                } else {
                    None
                }
            }

            /// Returns the raw reason octet.
            #[must_use]
            pub const fn raw(self) -> u8 {
                self.0.raw()
            }

            /// Returns the underlying status.
            #[must_use]
            pub const fn status(self) -> Status {
                self.0
            }

            /// Returns a human-readable name for the reason.
            #[must_use]
            pub const fn name(self) -> &'static str {
                self.0.name()
            }
        }

        impl From<$name> for Status {
            fn from(reason: $name) -> Self {
                reason.0
            }
        }

        impl TryFrom<Status> for $name {
            type Error = crate::error::Error;

            fn try_from(status: Status) -> Result<Self, Self::Error> {
                Self::from_status(status).ok_or(crate::error::Error::InvalidParameter)
            }
        }
    };
}

reason_type!(
    /// Reason parameter for `HCI_Disconnect` (Vol 4 Part E §7.1.6).
    ///
    /// The Core specification permits only `0x05`, `0x13` to `0x15`, `0x1A`,
    /// `0x29`, and `0x3B` in this field. Other codes, including `Success`, are
    /// rejected at construction and cannot be encoded.
    DisconnectReason,
    "DisconnectReason(0x{:02x}: {})",
    code,
    matches!(code, 0x05 | 0x13..=0x15 | 0x1a | 0x29 | 0x3b)
);

impl DisconnectReason {
    /// Authentication failure (`0x05`).
    pub const AUTHENTICATION_FAILURE: Self = Self(Status::AUTHENTICATION_FAILURE);
    /// Remote user terminated the connection (`0x13`).
    pub const REMOTE_USER_TERMINATED_CONNECTION: Self =
        Self(Status::REMOTE_USER_TERMINATED_CONNECTION);
    /// Remote device terminated the connection due to low resources (`0x14`).
    pub const REMOTE_DEVICE_TERMINATED_CONNECTION_LOW_RESOURCES: Self =
        Self(Status::REMOTE_DEVICE_TERMINATED_CONNECTION_LOW_RESOURCES);
    /// Remote device terminated the connection due to power off (`0x15`).
    pub const REMOTE_DEVICE_TERMINATED_CONNECTION_POWER_OFF: Self =
        Self(Status::REMOTE_DEVICE_TERMINATED_CONNECTION_POWER_OFF);
    /// Unsupported remote feature (`0x1A`).
    pub const UNSUPPORTED_REMOTE_FEATURE: Self = Self(Status::UNSUPPORTED_REMOTE_FEATURE);
    /// Pairing with unit key not supported (`0x29`).
    pub const PAIRING_WITH_UNIT_KEY_NOT_SUPPORTED: Self =
        Self(Status::PAIRING_WITH_UNIT_KEY_NOT_SUPPORTED);
    /// Unacceptable connection parameters (`0x3B`).
    pub const UNACCEPTABLE_CONNECTION_PARAMETERS: Self =
        Self(Status::UNACCEPTABLE_CONNECTION_PARAMETERS);
}

reason_type!(
    /// Reason parameter for `HCI_Reject_Connection_Request` (Vol 4 Part E
    /// §7.1.9) and `HCI_Reject_Synchronous_Connection_Request` (§7.1.28).
    ///
    /// Both commands accept only the Host Reject error codes `0x0D` to `0x0F`.
    HostRejectReason,
    "HostRejectReason(0x{:02x}: {})",
    code,
    matches!(code, 0x0d..=0x0f)
);

impl HostRejectReason {
    /// Rejected due to limited resources (`0x0D`).
    pub const REJECTED_DUE_TO_LIMITED_RESOURCES: Self =
        Self(Status::REJECTED_DUE_TO_LIMITED_RESOURCES);
    /// Rejected due to security reasons (`0x0E`).
    pub const REJECTED_DUE_TO_SECURITY_REASONS: Self =
        Self(Status::REJECTED_DUE_TO_SECURITY_REASONS);
    /// Rejected due to an unacceptable BD_ADDR (`0x0F`).
    pub const REJECTED_DUE_TO_UNACCEPTABLE_BD_ADDR: Self =
        Self(Status::REJECTED_DUE_TO_UNACCEPTABLE_BD_ADDR);
}

reason_type!(
    /// Reason parameter for `HCI_IO_Capability_Request_Negative_Reply`
    /// (Vol 4 Part E §7.1.36).
    ///
    /// The specification accepts any error code except `Secure Simple Pairing
    /// Not Supported by Host` (`0x37`), which shall not be used. `Success`
    /// (`0x00`) and the host-synthesized sentinels are also rejected because
    /// they are not error reasons. Unassigned codes stay accepted for forward
    /// compatibility.
    IoCapabilityNegativeReplyReason,
    "IoCapabilityNegativeReplyReason(0x{:02x}: {})",
    code,
    code != 0x00 && code != 0x37 && !Status::new(code).is_host_internal()
);

impl IoCapabilityNegativeReplyReason {
    /// Authentication failure (`0x05`).
    pub const AUTHENTICATION_FAILURE: Self = Self(Status::AUTHENTICATION_FAILURE);
    /// PIN or key missing (`0x06`).
    pub const PIN_OR_KEY_MISSING: Self = Self(Status::PIN_OR_KEY_MISSING);
    /// Pairing not allowed (`0x18`).
    pub const PAIRING_NOT_ALLOWED: Self = Self(Status::PAIRING_NOT_ALLOWED);
    /// Insufficient security (`0x2F`).
    pub const INSUFFICIENT_SECURITY: Self = Self(Status::INSUFFICIENT_SECURITY);
    /// Unspecified error (`0x1F`).
    pub const UNSPECIFIED_ERROR: Self = Self(Status::UNSPECIFIED_ERROR);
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
        assert_eq!(op::WRITE_PAGE_SCAN_ACTIVITY, 0x0c1c);
        assert_eq!(op::WRITE_INQUIRY_SCAN_ACTIVITY, 0x0c1e);
        assert_eq!(op::WRITE_INQUIRY_SCAN_TYPE, 0x0c43);
        assert_eq!(op::WRITE_INQUIRY_MODE, 0x0c45);
        assert_eq!(op::WRITE_PAGE_SCAN_TYPE, 0x0c47);
        assert_eq!(op::WRITE_EXTENDED_INQUIRY_RESPONSE, 0x0c52);
        assert_eq!(op::WRITE_SYNCHRONOUS_FLOW_CONTROL_ENABLE, 0x0c2f);
        assert_eq!(op::WRITE_SCO_PCM_INT_PARAM, 0xfc1c);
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
        assert!(has(event_code::CONNECTION_PACKET_TYPE_CHANGED));
        // Page Scan Mode Change (0x1F, bit 30) was removed from the spec.
        assert_eq!(EVENT_MASK_DEFAULT & (1u64 << 30), 0);
        assert!(!has(0x3e));
    }

    #[test]
    fn status_helpers() {
        assert!(Status::SUCCESS.is_success());
        assert!(!Status::PAGE_TIMEOUT.is_success());
        assert_eq!(Status::PAGE_TIMEOUT.raw(), 0x04);
        assert_eq!(Status::CONNECTION_FAILED_TO_BE_ESTABLISHED.raw(), 0x3e);
        assert_eq!(
            Status::CONNECTION_FAILED_TO_BE_ESTABLISHED.name(),
            "connection failed to be established / synchronization timeout"
        );
    }

    #[test]
    fn assigned_status_codes_have_spec_names() {
        assert_eq!(
            Status::CONNECTION_LIMIT_EXCEEDED.name(),
            "connection limit exceeded"
        );
        assert_eq!(
            Status::REJECTED_DUE_TO_LIMITED_RESOURCES.name(),
            "rejected due to limited resources"
        );
        assert_eq!(
            Status::REJECTED_DUE_TO_SECURITY_REASONS.name(),
            "rejected due to security reasons"
        );
        assert_eq!(
            Status::new(0x3d).name(),
            "connection terminated due to MIC failure"
        );
        assert_eq!(Status::new(0x38).name(), "host busy - pairing");
        // Unassigned octets are treated as Unspecified Error (0x1F).
        assert_eq!(Status::new(0x2b).name(), Status::UNSPECIFIED_ERROR.name());
        assert_eq!(Status::new(0xff).name(), Status::UNSPECIFIED_ERROR.name());
    }

    #[test]
    fn disconnect_reason_accepts_only_spec_values() {
        for code in 0u8..=u8::MAX {
            let expected = matches!(code, 0x05 | 0x13..=0x15 | 0x1a | 0x29 | 0x3b);
            assert_eq!(
                DisconnectReason::new(code).is_some(),
                expected,
                "code {code:#04x}"
            );
        }
        assert_eq!(DisconnectReason::new(0x00), None);
        assert_eq!(DisconnectReason::new(0x04), None);
        assert_eq!(
            DisconnectReason::from_status(Status::AUTHENTICATION_FAILURE),
            Some(DisconnectReason::AUTHENTICATION_FAILURE)
        );
        assert_eq!(
            DisconnectReason::from_status(Status::CONNECTION_TERMINATED_BY_LOCAL_HOST),
            None
        );
        assert_eq!(
            DisconnectReason::UNACCEPTABLE_CONNECTION_PARAMETERS.raw(),
            0x3b
        );
        assert_eq!(
            DisconnectReason::UNACCEPTABLE_CONNECTION_PARAMETERS.name(),
            "unacceptable connection parameters"
        );
        assert_eq!(
            Status::from(DisconnectReason::REMOTE_USER_TERMINATED_CONNECTION),
            Status::REMOTE_USER_TERMINATED_CONNECTION
        );
        assert_eq!(
            DisconnectReason::try_from(Status::AUTHENTICATION_FAILURE),
            Ok(DisconnectReason::AUTHENTICATION_FAILURE)
        );
        assert_eq!(
            DisconnectReason::try_from(Status::SUCCESS),
            Err(crate::error::Error::InvalidParameter)
        );
    }

    #[test]
    fn host_reject_reason_accepts_only_host_reject_codes() {
        for code in 0u8..=u8::MAX {
            let expected = matches!(code, 0x0d..=0x0f);
            assert_eq!(
                HostRejectReason::new(code).is_some(),
                expected,
                "code {code:#04x}"
            );
        }
        assert_eq!(
            HostRejectReason::new(0x0d),
            Some(HostRejectReason::REJECTED_DUE_TO_LIMITED_RESOURCES)
        );
        assert_eq!(HostRejectReason::new(0x10), None);
        assert_eq!(HostRejectReason::new(0x00), None);
        assert_eq!(
            HostRejectReason::from_status(Status::REJECTED_DUE_TO_SECURITY_REASONS),
            Some(HostRejectReason::REJECTED_DUE_TO_SECURITY_REASONS)
        );
        assert_eq!(
            HostRejectReason::from_status(Status::UNSUPPORTED_FEATURE),
            None
        );
        assert_eq!(
            HostRejectReason::try_from(Status::REJECTED_DUE_TO_UNACCEPTABLE_BD_ADDR),
            Ok(HostRejectReason::REJECTED_DUE_TO_UNACCEPTABLE_BD_ADDR)
        );
        assert_eq!(
            HostRejectReason::try_from(Status::HOST_PROTOCOL_ERROR),
            Err(crate::error::Error::InvalidParameter)
        );
    }

    #[test]
    fn io_capability_negative_reply_reason_excludes_success_and_forbidden_code() {
        // Success is not a rejection reason, and §7.1.36 forbids 0x37.
        assert_eq!(IoCapabilityNegativeReplyReason::new(0x00), None);
        assert_eq!(IoCapabilityNegativeReplyReason::new(0x37), None);
        // Host-synthesized sentinels are not wire error codes.
        assert_eq!(IoCapabilityNegativeReplyReason::new(0xfc), None);
        assert_eq!(IoCapabilityNegativeReplyReason::new(0xfd), None);
        assert_eq!(IoCapabilityNegativeReplyReason::new(0xfe), None);
        assert_eq!(
            IoCapabilityNegativeReplyReason::from_status(Status::HOST_TIMEOUT),
            None
        );
        assert_eq!(
            IoCapabilityNegativeReplyReason::new(0x05),
            Some(IoCapabilityNegativeReplyReason::AUTHENTICATION_FAILURE)
        );
        assert_eq!(
            IoCapabilityNegativeReplyReason::new(0x2f),
            Some(IoCapabilityNegativeReplyReason::INSUFFICIENT_SECURITY)
        );
        // Unassigned codes may be assigned by a future revision.
        assert_eq!(
            IoCapabilityNegativeReplyReason::new(0x40).map(IoCapabilityNegativeReplyReason::raw),
            Some(0x40)
        );
        assert_eq!(
            IoCapabilityNegativeReplyReason::new(0xff).map(IoCapabilityNegativeReplyReason::raw),
            Some(0xff)
        );
        assert_eq!(
            IoCapabilityNegativeReplyReason::try_from(Status::PAIRING_NOT_ALLOWED),
            Ok(IoCapabilityNegativeReplyReason::PAIRING_NOT_ALLOWED)
        );
        assert_eq!(
            IoCapabilityNegativeReplyReason::try_from(
                Status::SECURE_SIMPLE_PAIRING_NOT_SUPPORTED_BY_HOST
            ),
            Err(crate::error::Error::InvalidParameter)
        );
    }

    #[test]
    fn connection_failed_to_be_established_uses_the_synchronization_timeout_code() {
        // Vol 1 Part F Table 1.1 / §2.59: 0x3E is "Connection Failed to be
        // Established / Synchronization Timeout"; 0x20 is "Unsupported LMP
        // Parameter Value / Unsupported LL Parameter Value".
        assert_eq!(
            Status::new(0x3e),
            Status::CONNECTION_FAILED_TO_BE_ESTABLISHED
        );
        assert_eq!(
            Status::new(0x3e).name(),
            "connection failed to be established / synchronization timeout"
        );
        assert_ne!(
            Status::new(0x20),
            Status::CONNECTION_FAILED_TO_BE_ESTABLISHED
        );
    }
}
