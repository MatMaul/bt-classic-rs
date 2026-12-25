//! Typed HCI commands and their wire encoding.

use bt_core::collections::String;

use crate::{sco::RetransmissionEffort, sco::ScoParams, sco::VoiceSetting};
use bt_core::addr::{
    AuthenticationRequirements, BdAddr, ClassOfDevice, ConnHandle, IoCapabilities, LinkKey,
    OobDataPresent, Passkey, PinCode, Role,
};
use bt_core::error::Error;
use bt_core::hci::codes::{
    self, DisconnectReason, HostRejectReason, IoCapabilityNegativeReplyReason,
};
use bt_core::wire::Writer;

/// Smallest assigned `LAP` accepted by `Inquiry` (Vol 4 Part E §7.1.1).
const INQUIRY_LAP_MIN: u32 = 0x009e_8b00;
/// Largest assigned `LAP` accepted by `Inquiry` (Vol 4 Part E §7.1.1).
const INQUIRY_LAP_MAX: u32 = 0x009e_8b3f;
/// Smallest `Inquiry_Length` in 1.28 s units (Vol 4 Part E §7.1.1).
const INQUIRY_LENGTH_MIN: u8 = 0x01;
/// Largest `Inquiry_Length` in 1.28 s units (Vol 4 Part E §7.1.1).
const INQUIRY_LENGTH_MAX: u8 = 0x30;
/// Smallest `Connection_Accept_Timeout` in baseband slots (Vol 4 Part E
/// §7.3.14).
const CONNECTION_ACCEPT_TIMEOUT_MIN: u16 = 0x0001;
/// Largest `Connection_Accept_Timeout` in baseband slots (Vol 4 Part E §7.3.14).
const CONNECTION_ACCEPT_TIMEOUT_MAX: u16 = 0xb540;

/// Scan enable modes for the `Write Scan Enable` command.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[repr(u8)]
pub enum ScanEnable {
    /// Neither inquiry nor page scan.
    None = 0x00,
    /// Inquiry scan only.
    Inquiry = 0x01,
    /// Page scan only.
    Page = 0x02,
    /// Inquiry and page scan.
    Both = 0x03,
}

impl ScanEnable {
    /// Returns the HCI parameter value.
    #[must_use]
    pub const fn to_hci(self) -> u8 {
        self as u8
    }

    /// Returns whether inquiry scan is enabled.
    #[must_use]
    pub const fn inquiry_scan(self) -> bool {
        self.to_hci() & 0x01 != 0
    }

    /// Returns whether page scan is enabled.
    #[must_use]
    pub const fn page_scan(self) -> bool {
        self.to_hci() & 0x02 != 0
    }

    /// Returns this mode with inquiry scan enabled or disabled.
    #[must_use]
    pub const fn with_inquiry_scan(self, enabled: bool) -> Self {
        match (enabled, self.page_scan()) {
            (true, true) => Self::Both,
            (true, false) => Self::Inquiry,
            (false, true) => Self::Page,
            (false, false) => Self::None,
        }
    }

    /// Returns this mode with page scan enabled or disabled.
    #[must_use]
    pub const fn with_page_scan(self, enabled: bool) -> Self {
        match (self.inquiry_scan(), enabled) {
            (true, true) => Self::Both,
            (true, false) => Self::Inquiry,
            (false, true) => Self::Page,
            (false, false) => Self::None,
        }
    }
}

/// Inquiry result reporting mode for the `Write Inquiry Mode` command.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[repr(u8)]
pub enum InquiryMode {
    /// Report devices with the standard `Inquiry Result` event only.
    Standard = 0x00,
    /// Report devices with the `Inquiry Result with RSSI` event.
    Rssi = 0x01,
    /// Report devices with the `Inquiry Result with RSSI` and `Extended
    /// Inquiry Result` events.
    RssiAndExtended = 0x02,
}

impl InquiryMode {
    /// Returns the HCI parameter value.
    #[must_use]
    pub const fn to_hci(self) -> u8 {
        self as u8
    }
}

/// Scan type for `Write Inquiry Scan Type` and `Write Page Scan Type`.
///
/// Interlaced scan is optional in the Core specification (Vol 4 Part E §6.4,
/// §6.11). GAP uses it to halve discovery and connection times at the cost of
/// up to twice the power consumption (Vol 3 Part C §4.1, §4.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[repr(u8)]
pub enum ScanType {
    /// Non-interlaced (normal) scan, mandatory and the controller default.
    #[default]
    Standard = 0x00,
    /// Interlaced scan, optional in the controller.
    Interlaced = 0x01,
}

impl ScanType {
    /// Returns the HCI parameter value.
    #[must_use]
    pub const fn to_hci(self) -> u8 {
        self as u8
    }
}

/// Inquiry/page scan interval and window, in 0.625 ms baseband slots.
///
/// `interval` is the time between consecutive scans and `window` the duration
/// of each scan. Vol 4 Part E §6.2/§6.3 and §6.8/§6.9 bound the interval to
/// `0x0012..=0x1000` (even values only) and the window to
/// `0x0011..=interval`, so this type only represents valid combinations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ScanActivity {
    interval: u16,
    window: u16,
}

impl ScanActivity {
    /// Smallest valid scan interval (11.25 ms).
    pub const MIN_INTERVAL: u16 = 0x0012;
    /// Largest valid scan interval (2560 ms).
    pub const MAX_INTERVAL: u16 = 0x1000;
    /// Smallest valid scan window (10.625 ms).
    pub const MIN_WINDOW: u16 = 0x0011;
    /// Largest valid scan window (2560 ms).
    pub const MAX_WINDOW: u16 = 0x1000;

    /// Creates a scan activity from an interval and a window.
    ///
    /// Returns [`Error::InvalidParameter`] unless `interval` is even and in
    /// `0x0012..=0x1000`, `window` is in `0x0011..=0x1000`, and the window does
    /// not exceed the interval (Vol 4 Part E §6.2/§6.3).
    pub const fn new(interval: u16, window: u16) -> Result<Self, Error> {
        if interval < Self::MIN_INTERVAL
            || interval > Self::MAX_INTERVAL
            || !interval.is_multiple_of(2)
            || window < Self::MIN_WINDOW
            || window > interval
        {
            return Err(Error::InvalidParameter);
        }
        Ok(Self { interval, window })
    }

    /// Returns the scan interval in 0.625 ms units.
    #[must_use]
    pub const fn interval(self) -> u16 {
        self.interval
    }

    /// Returns the scan window in 0.625 ms units.
    #[must_use]
    pub const fn window(self) -> u16 {
        self.window
    }
}

/// The `Flow_Control_Enable` value of `Set Controller to Host Flow Control`
/// (Vol 4 Part E §7.3.38).
///
/// The parameter is a two-bit mask: bit 0 enables flow control for ACL data and
/// bit 1 enables it for synchronous data. Only `0x00`–`0x03` are defined.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[repr(u8)]
pub enum FlowControlEnable {
    /// Flow control off in the controller-to-host direction.
    #[default]
    Off = 0x00,
    /// Flow control on for ACL data, off for synchronous data.
    Acl = 0x01,
    /// Flow control off for ACL data, on for synchronous data.
    Synchronous = 0x02,
    /// Flow control on for both ACL and synchronous data.
    Both = 0x03,
}

impl FlowControlEnable {
    /// Decodes a defined HCI flow-control value.
    pub const fn from_hci(value: u8) -> Option<Self> {
        match value {
            0x00 => Some(Self::Off),
            0x01 => Some(Self::Acl),
            0x02 => Some(Self::Synchronous),
            0x03 => Some(Self::Both),
            _ => None,
        }
    }

    /// Returns the HCI parameter value.
    #[must_use]
    pub const fn to_hci(self) -> u8 {
        self as u8
    }
}

/// Parameters for the Broadcom/Cypress/Infineon `Write_SCO_PCM_Int_Param`
/// vendor command.
///
/// The command selects where the controller sends and receives synchronous
/// audio. `routing == 0` is the PCM/I2S interface and `routing == 1` is the HCI
/// transport. The remaining fields only matter for the PCM route; a host that
/// carries SCO over HCI leaves them zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ScoPcmIntParams {
    /// SCO routing: 0 = PCM/I2S, 1 = HCI transport, 2 = codec, 3 = I2S.
    pub routing: u8,
    /// PCM interface rate: 0 = 128 kbit/s, 1 = 256, 2 = 512, 3 = 1024, 4 = 2048.
    pub pcm_interface_rate: u8,
    /// PCM frame type: 0 = short, 1 = long.
    pub frame_type: u8,
    /// PCM sync mode: 0 = slave, 1 = master.
    pub sync_mode: u8,
    /// PCM clock mode: 0 = slave, 1 = master.
    pub clock_mode: u8,
}

impl ScoPcmIntParams {
    /// Routes synchronous audio over the HCI transport.
    pub const HCI_TRANSPORT: Self = Self {
        routing: 1,
        pcm_interface_rate: 0,
        frame_type: 0,
        sync_mode: 0,
        clock_mode: 0,
    };
}

/// A typed HCI command supported by the core.
///
/// Commands carry fixed-size inline parameter storage. This keeps
/// `poll_command` allocation-free; the largest variants are the local-name and
/// PIN commands.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Reset the controller.
    Reset,
    /// Read the local HCI/LMP version information.
    ReadLocalVersionInformation,
    /// Read the local BD_ADDR.
    ReadBdAddr,
    /// Read the controller ACL/SCO buffer sizes and packet counts.
    ReadBufferSize,
    /// Read the list of HCI commands supported by the local controller.
    ReadLocalSupportedCommands,
    /// Read the local supported LMP feature bits.
    ReadLocalSupportedFeatures,
    /// Read a page of local extended LMP features.
    ReadLocalExtendedFeatures {
        /// Feature page number.
        page_number: u8,
    },
    /// Set the page-0 event mask.
    SetEventMask(u64),
    /// Set the page-2 event mask.
    SetEventMaskPage2(u64),
    /// Write the local device name.
    WriteLocalName(String<248>),
    /// Write the Class of Device.
    WriteClassOfDevice(ClassOfDevice),
    /// Write the Extended Inquiry Response.
    WriteExtendedInquiryResponse {
        /// Whether the controller must transmit the EIR with FEC.
        fec_required: bool,
        /// Zero-padded Extended Inquiry Response data.
        data: [u8; 240],
    },
    /// Set the inquiry result reporting mode.
    WriteInquiryMode(InquiryMode),
    /// Set inquiry/page scan enable.
    WriteScanEnable(ScanEnable),
    /// Set the inquiry scan interval and window.
    WriteInquiryScanActivity(ScanActivity),
    /// Set the page scan interval and window.
    WritePageScanActivity(ScanActivity),
    /// Set the inquiry scan type.
    WriteInquiryScanType(ScanType),
    /// Set the page scan type.
    WritePageScanType(ScanType),
    /// Set the page timeout, in baseband slots.
    ///
    /// Encoding fails with [`Error::InvalidParameter`] for zero, which is
    /// outside the `0x0001..=0xFFFF` range (Vol 4 Part E §7.3.16).
    WritePageTimeout(u16),
    /// Set the connection accept timeout, in baseband slots.
    ///
    /// Encoding fails with [`Error::InvalidParameter`] outside
    /// `0x0001..=0xB540` (Vol 4 Part E §7.3.14).
    WriteConnectionAcceptTimeout(u16),
    /// Set the link supervision timeout for an ACL link, in 0.625 ms units.
    WriteLinkSupervisionTimeout {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Link supervision timeout.
        timeout: u16,
    },
    /// Enable or disable Secure Simple Pairing mode.
    WriteSimplePairingMode(bool),
    /// Set Secure Connections host support.
    WriteSecureConnectionsHostSupport(bool),
    /// Set the legacy authentication enable policy.
    WriteAuthenticationEnable(bool),
    /// Configure controller-to-host flow control.
    SetControllerToHostFlowControl(FlowControlEnable),
    /// Configure the host's ACL/SCO buffer sizes.
    ///
    /// Encoding fails with [`Error::InvalidParameter`] unless `acl_mtu`,
    /// `sco_mtu`, and `acl_packets` are non-zero (Vol 4 Part E §7.3.39).
    /// `sco_packets == 0` is valid and advertises that SCO/eSCO over HCI is
    /// not supported.
    HostBufferSize {
        /// Host ACL data packet length (`0x0001..=0xFFFF`).
        acl_mtu: u16,
        /// Host synchronous data packet length (`0x01..=0xFF`).
        sco_mtu: u8,
        /// Total host ACL data packets (`0x0001..=0xFFFF`).
        acl_packets: u16,
        /// Total host synchronous data packets (`0` means unsupported).
        sco_packets: u16,
    },
    /// Return controller-to-host buffers to the controller.
    ///
    /// This command does not generate a `Command Complete` or `Command
    /// Status` event. It is only sent while controller-to-host flow control is
    /// enabled; without it the controller stops delivering ACL/SCO packets
    /// once the host buffers advertised by [`Self::HostBufferSize`] are used.
    HostNumberOfCompletedPackets {
        /// Connection handle the packets belonged to.
        handle: ConnHandle,
        /// Number of completed packets for this handle.
        count: u16,
    },
    /// Enable or disable synchronous flow control reporting.
    WriteSynchronousFlowControlEnable(bool),
    /// Set the Broadcom/Cypress/Infineon synchronous audio route.
    WriteScoPcmIntParam(ScoPcmIntParams),
    /// Start an inquiry.
    ///
    /// Encoding fails with [`Error::InvalidParameter`] unless `lap` is in
    /// `0x9E8B00..=0x9E8B3F` and `duration` is in `0x01..=0x30` (Vol 4 Part E
    /// §7.1.1).
    Inquiry {
        /// Inquiry Access Code LAP (`0x9E8B00..=0x9E8B3F`).
        lap: u32,
        /// Inquiry duration in units of 1.28 seconds (`0x01..=0x30`).
        duration: u8,
        /// Maximum number of responses, or zero for unlimited.
        max_responses: u8,
    },
    /// Cancel an active inquiry.
    InquiryCancel,
    /// Request the remote device name.
    RemoteNameRequest {
        /// Remote address.
        addr: BdAddr,
        /// Page scan repetition mode.
        page_scan_repetition_mode: u8,
        /// Clock offset.
        clock_offset: u16,
    },
    /// Cancel an outstanding remote name request.
    RemoteNameRequestCancel(BdAddr),
    /// Create an ACL connection.
    CreateConnection {
        /// Remote address.
        addr: BdAddr,
        /// Packet type mask.
        packet_type: u16,
        /// Page scan repetition mode.
        page_scan_repetition_mode: u8,
        /// Clock offset.
        clock_offset: u16,
        /// Whether a role switch is allowed.
        allow_role_switch: bool,
    },
    /// Cancel an outstanding create-connection procedure.
    CreateConnectionCancel(BdAddr),
    /// Accept an incoming connection request.
    AcceptConnectionRequest {
        /// Remote address.
        addr: BdAddr,
        /// Requested local role.
        role: Role,
    },
    /// Reject an incoming connection request.
    RejectConnectionRequest {
        /// Remote address.
        addr: BdAddr,
        /// Rejection reason.
        reason: HostRejectReason,
    },
    /// Change the packet types allowed on an established connection.
    ///
    /// Vol 4 Part E §7.1.14. For an SCO `Link_Type` handle the packet-type
    /// table uses bits 5-7 for HV1/HV2/HV3; all other bits are reserved.
    ChangeConnectionPacketType {
        /// Connection handle (ACL or SCO link).
        handle: ConnHandle,
        /// Packet-type bitmask.
        packet_type: u16,
    },
    /// Set up a synchronous connection to an established ACL link.
    SetupSynchronousConnection {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Transmit bandwidth in bytes per second.
        transmit_bandwidth: u32,
        /// Receive bandwidth in bytes per second.
        receive_bandwidth: u32,
        /// Maximum latency in milliseconds.
        max_latency: u16,
        /// Voice setting.
        voice_setting: VoiceSetting,
        /// Retransmission effort.
        retransmission_effort: RetransmissionEffort,
        /// Packet-type bitmask.
        packet_type: u16,
    },
    /// Accept an incoming synchronous connection request.
    AcceptSynchronousConnectionRequest {
        /// Remote address.
        addr: BdAddr,
        /// Transmit bandwidth in bytes per second.
        transmit_bandwidth: u32,
        /// Receive bandwidth in bytes per second.
        receive_bandwidth: u32,
        /// Maximum latency in milliseconds.
        max_latency: u16,
        /// Voice setting.
        voice_setting: VoiceSetting,
        /// Retransmission effort.
        retransmission_effort: RetransmissionEffort,
        /// Packet-type bitmask.
        packet_type: u16,
    },
    /// Reject an incoming synchronous connection request.
    RejectSynchronousConnectionRequest {
        /// Remote address.
        addr: BdAddr,
        /// Rejection reason.
        reason: HostRejectReason,
    },
    /// Set up an enhanced synchronous connection.
    EnhancedSetupSynchronousConnection {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Synchronous parameters. The enhanced fields come from
        /// `params.esco`; encoding fails when it is `None`.
        params: ScoParams,
    },
    /// Accept an incoming enhanced synchronous connection request.
    EnhancedAcceptSynchronousConnectionRequest {
        /// Remote address.
        addr: BdAddr,
        /// Synchronous parameters. The enhanced fields come from
        /// `params.esco`; encoding fails when it is `None`.
        params: ScoParams,
    },
    /// Read the controller voice setting.
    ReadVoiceSetting,
    /// Write the controller voice setting.
    WriteVoiceSetting(VoiceSetting),
    /// Disconnect an ACL link.
    Disconnect {
        /// Connection handle.
        handle: ConnHandle,
        /// Disconnect reason.
        reason: DisconnectReason,
    },
    /// Read the remote supported features.
    ReadRemoteSupportedFeatures(ConnHandle),
    /// Read a page of remote extended features.
    ReadRemoteExtendedFeatures {
        /// Connection handle.
        handle: ConnHandle,
        /// Feature page number.
        page_number: u8,
    },
    /// Read the remote version information.
    ReadRemoteVersionInformation(ConnHandle),
    /// Read the remote clock offset.
    ReadClockOffset(ConnHandle),
    /// Discover the current role.
    RoleDiscovery(ConnHandle),
    /// Request authentication of an ACL link.
    AuthenticationRequested(ConnHandle),
    /// Enable or disable link encryption.
    SetConnectionEncryption {
        /// Connection handle.
        handle: ConnHandle,
        /// Whether encryption should be enabled.
        enable: bool,
    },
    /// Read the current encryption key size for an encrypted link.
    ReadEncryptionKeySize(ConnHandle),
    /// Reply to a link key request.
    LinkKeyRequestReply {
        /// Remote address.
        addr: BdAddr,
        /// Stored link key.
        key: LinkKey,
    },
    /// Reject a link key request.
    LinkKeyRequestNegativeReply(BdAddr),
    /// Reply to a legacy PIN code request.
    PinCodeRequestReply {
        /// Remote address.
        addr: BdAddr,
        /// PIN code.
        pin: PinCode,
    },
    /// Reject a legacy PIN code request.
    PinCodeRequestNegativeReply(BdAddr),
    /// Reply to an IO capability request.
    IoCapabilityRequestReply {
        /// Remote address.
        addr: BdAddr,
        /// Local IO capabilities.
        io_capability: IoCapabilities,
        /// OOB data present flags.
        oob_data_present: OobDataPresent,
        /// Authentication requirements.
        authentication_requirements: AuthenticationRequirements,
    },
    /// Reject an IO capability request.
    IoCapabilityRequestNegativeReply {
        /// Remote address.
        addr: BdAddr,
        /// Rejection reason.
        reason: IoCapabilityNegativeReplyReason,
    },
    /// Confirm a numeric comparison.
    UserConfirmationRequestReply(BdAddr),
    /// Reject a numeric comparison.
    UserConfirmationRequestNegativeReply(BdAddr),
    /// Reply to a passkey request.
    UserPasskeyRequestReply {
        /// Remote address.
        addr: BdAddr,
        /// Passkey value.
        passkey: Passkey,
    },
    /// Reject a passkey request.
    UserPasskeyRequestNegativeReply(BdAddr),
    /// Reply to a remote OOB data request with P-192 values.
    RemoteOobDataRequestReply {
        /// Remote address.
        addr: BdAddr,
        /// OOB data C.
        c: [u8; 16],
        /// OOB data R.
        r: [u8; 16],
    },
    /// Reply to a remote OOB data request with P-192 and P-256 values.
    RemoteOobExtendedDataRequestReply {
        /// Remote address.
        addr: BdAddr,
        /// P-192 OOB data C.
        c_192: [u8; 16],
        /// P-192 OOB data R.
        r_192: [u8; 16],
        /// P-256 OOB data C.
        c_256: [u8; 16],
        /// P-256 OOB data R.
        r_256: [u8; 16],
    },
    /// Reject a remote OOB data request.
    RemoteOobDataRequestNegativeReply(BdAddr),
}

impl Command {
    /// Returns whether the command parameters carry secret material.
    ///
    /// Logging redacts the parameters of these commands instead of logging the
    /// link key, PIN, passkey, or OOB data they carry.
    #[must_use]
    pub const fn carries_secret(&self) -> bool {
        matches!(
            self,
            Self::LinkKeyRequestReply { .. }
                | Self::PinCodeRequestReply { .. }
                | Self::UserPasskeyRequestReply { .. }
                | Self::RemoteOobDataRequestReply { .. }
                | Self::RemoteOobExtendedDataRequestReply { .. }
        )
    }

    /// Returns the 16-bit HCI opcode.
    #[must_use]
    pub const fn opcode(&self) -> u16 {
        match self {
            Self::Reset => codes::op::RESET,
            Self::ReadLocalVersionInformation => codes::op::READ_LOCAL_VERSION_INFORMATION,
            Self::ReadBdAddr => codes::op::READ_BD_ADDR,
            Self::ReadBufferSize => codes::op::READ_BUFFER_SIZE,
            Self::ReadLocalSupportedCommands => codes::op::READ_LOCAL_SUPPORTED_COMMANDS,
            Self::ReadLocalSupportedFeatures => codes::op::READ_LOCAL_SUPPORTED_FEATURES,
            Self::ReadLocalExtendedFeatures { .. } => codes::op::READ_LOCAL_EXTENDED_FEATURES,
            Self::SetEventMask(_) => codes::op::SET_EVENT_MASK,
            Self::SetEventMaskPage2(_) => codes::op::SET_EVENT_MASK_PAGE_2,
            Self::WriteLocalName(_) => codes::op::WRITE_LOCAL_NAME,
            Self::WriteClassOfDevice(_) => codes::op::WRITE_CLASS_OF_DEVICE,
            Self::WriteExtendedInquiryResponse { .. } => codes::op::WRITE_EXTENDED_INQUIRY_RESPONSE,
            Self::WriteInquiryMode(_) => codes::op::WRITE_INQUIRY_MODE,
            Self::WriteScanEnable(_) => codes::op::WRITE_SCAN_ENABLE,
            Self::WriteInquiryScanActivity(_) => codes::op::WRITE_INQUIRY_SCAN_ACTIVITY,
            Self::WritePageScanActivity(_) => codes::op::WRITE_PAGE_SCAN_ACTIVITY,
            Self::WriteInquiryScanType(_) => codes::op::WRITE_INQUIRY_SCAN_TYPE,
            Self::WritePageScanType(_) => codes::op::WRITE_PAGE_SCAN_TYPE,
            Self::WritePageTimeout(_) => codes::op::WRITE_PAGE_TIMEOUT,
            Self::WriteConnectionAcceptTimeout(_) => codes::op::WRITE_CONNECTION_ACCEPT_TIMEOUT,
            Self::WriteLinkSupervisionTimeout { .. } => codes::op::WRITE_LINK_SUPERVISION_TIMEOUT,
            Self::WriteSimplePairingMode(_) => codes::op::WRITE_SIMPLE_PAIRING_MODE,
            Self::WriteSecureConnectionsHostSupport(_) => {
                codes::op::WRITE_SECURE_CONNECTIONS_HOST_SUPPORT
            }
            Self::WriteAuthenticationEnable(_) => codes::op::WRITE_AUTHENTICATION_ENABLE,
            Self::SetControllerToHostFlowControl(_) => {
                codes::op::SET_CONTROLLER_TO_HOST_FLOW_CONTROL
            }
            Self::HostBufferSize { .. } => codes::op::HOST_BUFFER_SIZE,
            Self::HostNumberOfCompletedPackets { .. } => {
                codes::op::HOST_NUMBER_OF_COMPLETED_PACKETS
            }
            Self::WriteSynchronousFlowControlEnable(_) => {
                codes::op::WRITE_SYNCHRONOUS_FLOW_CONTROL_ENABLE
            }
            Self::WriteScoPcmIntParam(_) => codes::op::WRITE_SCO_PCM_INT_PARAM,
            Self::Inquiry { .. } => codes::op::INQUIRY,
            Self::InquiryCancel => codes::op::INQUIRY_CANCEL,
            Self::RemoteNameRequest { .. } => codes::op::REMOTE_NAME_REQUEST,
            Self::RemoteNameRequestCancel(_) => codes::op::REMOTE_NAME_REQUEST_CANCEL,
            Self::CreateConnection { .. } => codes::op::CREATE_CONNECTION,
            Self::CreateConnectionCancel(_) => codes::op::CREATE_CONNECTION_CANCEL,
            Self::AcceptConnectionRequest { .. } => codes::op::ACCEPT_CONNECTION_REQUEST,
            Self::RejectConnectionRequest { .. } => codes::op::REJECT_CONNECTION_REQUEST,
            Self::ChangeConnectionPacketType { .. } => codes::op::CHANGE_CONNECTION_PACKET_TYPE,
            Self::SetupSynchronousConnection { .. } => codes::op::SETUP_SYNCHRONOUS_CONNECTION,
            Self::AcceptSynchronousConnectionRequest { .. } => {
                codes::op::ACCEPT_SYNCHRONOUS_CONNECTION_REQUEST
            }
            Self::RejectSynchronousConnectionRequest { .. } => {
                codes::op::REJECT_SYNCHRONOUS_CONNECTION_REQUEST
            }
            Self::EnhancedSetupSynchronousConnection { .. } => {
                codes::op::ENHANCED_SETUP_SYNCHRONOUS_CONNECTION
            }
            Self::EnhancedAcceptSynchronousConnectionRequest { .. } => {
                codes::op::ENHANCED_ACCEPT_SYNCHRONOUS_CONNECTION_REQUEST
            }
            Self::ReadVoiceSetting => codes::op::READ_VOICE_SETTING,
            Self::WriteVoiceSetting(_) => codes::op::WRITE_VOICE_SETTING,
            Self::Disconnect { .. } => codes::op::DISCONNECT,
            Self::ReadRemoteSupportedFeatures(_) => codes::op::READ_REMOTE_SUPPORTED_FEATURES,
            Self::ReadRemoteExtendedFeatures { .. } => codes::op::READ_REMOTE_EXTENDED_FEATURES,
            Self::ReadRemoteVersionInformation(_) => codes::op::READ_REMOTE_VERSION_INFORMATION,
            Self::ReadClockOffset(_) => codes::op::READ_CLOCK_OFFSET,
            Self::RoleDiscovery(_) => codes::op::ROLE_DISCOVERY,
            Self::AuthenticationRequested(_) => codes::op::AUTHENTICATION_REQUESTED,
            Self::SetConnectionEncryption { .. } => codes::op::SET_CONNECTION_ENCRYPTION,
            Self::ReadEncryptionKeySize(_) => codes::op::READ_ENCRYPTION_KEY_SIZE,
            Self::LinkKeyRequestReply { .. } => codes::op::LINK_KEY_REQUEST_REPLY,
            Self::LinkKeyRequestNegativeReply(_) => codes::op::LINK_KEY_REQUEST_NEGATIVE_REPLY,
            Self::PinCodeRequestReply { .. } => codes::op::PIN_CODE_REQUEST_REPLY,
            Self::PinCodeRequestNegativeReply(_) => codes::op::PIN_CODE_REQUEST_NEGATIVE_REPLY,
            Self::IoCapabilityRequestReply { .. } => codes::op::IO_CAPABILITY_REQUEST_REPLY,
            Self::IoCapabilityRequestNegativeReply { .. } => {
                codes::op::IO_CAPABILITY_REQUEST_NEGATIVE_REPLY
            }
            Self::UserConfirmationRequestReply(_) => codes::op::USER_CONFIRMATION_REQUEST_REPLY,
            Self::UserConfirmationRequestNegativeReply(_) => {
                codes::op::USER_CONFIRMATION_REQUEST_NEGATIVE_REPLY
            }
            Self::UserPasskeyRequestReply { .. } => codes::op::USER_PASSKEY_REQUEST_REPLY,
            Self::UserPasskeyRequestNegativeReply(_) => {
                codes::op::USER_PASSKEY_REQUEST_NEGATIVE_REPLY
            }
            Self::RemoteOobDataRequestReply { .. } => codes::op::REMOTE_OOB_DATA_REQUEST_REPLY,
            Self::RemoteOobExtendedDataRequestReply { .. } => {
                codes::op::REMOTE_OOB_EXTENDED_DATA_REQUEST_REPLY
            }
            Self::RemoteOobDataRequestNegativeReply(_) => {
                codes::op::REMOTE_OOB_DATA_REQUEST_NEGATIVE_REPLY
            }
        }
    }

    /// Returns the total encoded packet length, including the 3-byte HCI
    /// command header.
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        3 + self.parameter_len()
    }

    /// Returns the parameter length.
    #[must_use]
    pub const fn parameter_len(&self) -> usize {
        match self {
            Self::Reset
            | Self::ReadLocalVersionInformation
            | Self::ReadBdAddr
            | Self::ReadBufferSize
            | Self::ReadLocalSupportedCommands
            | Self::ReadLocalSupportedFeatures
            | Self::InquiryCancel
            | Self::ReadVoiceSetting => 0,
            Self::ReadLocalExtendedFeatures { .. } => 1,

            Self::SetEventMask(_) | Self::SetEventMaskPage2(_) => 8,
            Self::WriteLocalName(_) => 248,
            Self::WriteClassOfDevice(_) => 3,
            Self::WriteExtendedInquiryResponse { .. } => 241,
            Self::WriteScanEnable(_)
            | Self::WriteInquiryMode(_)
            | Self::WriteInquiryScanType(_)
            | Self::WritePageScanType(_)
            | Self::WriteSimplePairingMode(_)
            | Self::WriteSecureConnectionsHostSupport(_)
            | Self::WriteAuthenticationEnable(_)
            | Self::WriteSynchronousFlowControlEnable(_)
            | Self::SetControllerToHostFlowControl(_) => 1,
            Self::WriteInquiryScanActivity(_) | Self::WritePageScanActivity(_) => 4,
            Self::WritePageTimeout(_) | Self::WriteConnectionAcceptTimeout(_) => 2,
            Self::WriteLinkSupervisionTimeout { .. } => 4,
            Self::ChangeConnectionPacketType { .. } => 4,
            Self::SetupSynchronousConnection { .. } => 17,
            Self::AcceptSynchronousConnectionRequest { .. } => 21,
            Self::RejectSynchronousConnectionRequest { .. } => 7,
            Self::EnhancedSetupSynchronousConnection { .. } => 59,
            Self::EnhancedAcceptSynchronousConnectionRequest { .. } => 63,
            Self::WriteVoiceSetting(_) => 2,
            Self::HostBufferSize { .. } => 7,
            Self::HostNumberOfCompletedPackets { .. } => 5,
            Self::WriteScoPcmIntParam(_) => 5,
            Self::Inquiry { .. } => 5,
            Self::RemoteNameRequest { .. } => 10,
            Self::RemoteNameRequestCancel(_) | Self::CreateConnectionCancel(_) => 6,
            Self::CreateConnection { .. } => 13,
            Self::AcceptConnectionRequest { .. } | Self::RejectConnectionRequest { .. } => 7,
            Self::Disconnect { .. } => 3,
            Self::ReadRemoteSupportedFeatures(_)
            | Self::ReadRemoteVersionInformation(_)
            | Self::ReadClockOffset(_)
            | Self::RoleDiscovery(_)
            | Self::AuthenticationRequested(_)
            | Self::ReadEncryptionKeySize(_) => 2,
            Self::ReadRemoteExtendedFeatures { .. } => 3,
            Self::SetConnectionEncryption { .. } => 3,
            Self::LinkKeyRequestReply { .. } => 22,
            Self::LinkKeyRequestNegativeReply(_)
            | Self::UserConfirmationRequestReply(_)
            | Self::UserConfirmationRequestNegativeReply(_)
            | Self::UserPasskeyRequestNegativeReply(_)
            | Self::RemoteOobDataRequestNegativeReply(_) => 6,
            Self::PinCodeRequestReply { .. } => 23,
            Self::PinCodeRequestNegativeReply(_) => 6,
            Self::IoCapabilityRequestReply { .. } => 9,
            Self::IoCapabilityRequestNegativeReply { .. } => 7,
            Self::UserPasskeyRequestReply { .. } => 10,
            Self::RemoteOobDataRequestReply { .. } => 38,
            Self::RemoteOobExtendedDataRequestReply { .. } => 70,
        }
    }

    /// Encodes the complete HCI command packet into `out`.
    ///
    /// Returns the number of bytes written, including the opcode and parameter
    /// length header.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Error> {
        let len = self.encoded_len();
        if out.len() < len {
            return Err(Error::BufferTooSmall);
        }

        let mut writer = Writer::new(out);
        writer.le_u16(self.opcode())?;
        writer.u8(self.parameter_len() as u8)?;
        self.encode_parameters(&mut writer)?;
        debug_assert_eq!(writer.written(), len);
        Ok(len)
    }

    fn encode_parameters(&self, out: &mut Writer<'_>) -> Result<(), Error> {
        match self {
            Self::Reset
            | Self::ReadLocalVersionInformation
            | Self::ReadBdAddr
            | Self::ReadBufferSize
            | Self::ReadLocalSupportedCommands
            | Self::ReadLocalSupportedFeatures
            | Self::InquiryCancel
            | Self::ReadVoiceSetting => {}
            Self::ReadLocalExtendedFeatures { page_number } => out.u8(*page_number)?,
            Self::SetEventMask(mask) | Self::SetEventMaskPage2(mask) => out.le_u64(*mask)?,
            Self::WriteLocalName(name) => {
                out.bytes(name.as_bytes())?;
                out.zeros(248 - name.len())?;
            }
            Self::WriteClassOfDevice(cod) => out.bytes(&cod.to_hci_bytes())?,
            Self::WriteExtendedInquiryResponse { fec_required, data } => {
                out.u8(u8::from(*fec_required))?;
                out.bytes(data)?;
            }
            Self::WriteScanEnable(mode) => out.u8(mode.to_hci())?,
            Self::WriteInquiryMode(mode) => out.u8(mode.to_hci())?,
            Self::WriteInquiryScanType(scan_type) | Self::WritePageScanType(scan_type) => {
                out.u8(scan_type.to_hci())?;
            }
            Self::WriteInquiryScanActivity(activity) | Self::WritePageScanActivity(activity) => {
                out.le_u16(activity.interval())?;
                out.le_u16(activity.window())?;
            }
            Self::WritePageTimeout(timeout) => {
                if *timeout == 0 {
                    return Err(Error::InvalidParameter);
                }
                out.le_u16(*timeout)?;
            }
            Self::WriteConnectionAcceptTimeout(timeout) => {
                if !(CONNECTION_ACCEPT_TIMEOUT_MIN..=CONNECTION_ACCEPT_TIMEOUT_MAX)
                    .contains(timeout)
                {
                    return Err(Error::InvalidParameter);
                }
                out.le_u16(*timeout)?;
            }
            Self::WriteLinkSupervisionTimeout { handle, timeout } => {
                out.le_u16(handle.raw())?;
                out.le_u16(*timeout)?;
            }
            Self::WriteSimplePairingMode(enabled)
            | Self::WriteSecureConnectionsHostSupport(enabled)
            | Self::WriteAuthenticationEnable(enabled) => out.u8(u8::from(*enabled))?,
            Self::SetControllerToHostFlowControl(mode) => out.u8(mode.to_hci())?,
            Self::WriteSynchronousFlowControlEnable(enabled) => out.u8(u8::from(*enabled))?,
            // Vendor-defined 5-octet block, not Core: routing, rate, frame
            // type, sync mode, clock mode. Matches BlueZ `monitor/broadcom.c`
            // and BTstack `src/hci_cmd.c`; see
            // [`codes::op::WRITE_SCO_PCM_INT_PARAM`].
            Self::WriteScoPcmIntParam(params) => {
                out.u8(params.routing)?;
                out.u8(params.pcm_interface_rate)?;
                out.u8(params.frame_type)?;
                out.u8(params.sync_mode)?;
                out.u8(params.clock_mode)?;
            }
            Self::HostBufferSize {
                acl_mtu,
                sco_mtu,
                acl_packets,
                sco_packets,
            } => {
                if *acl_mtu == 0 || *sco_mtu == 0 || *acl_packets == 0 {
                    return Err(Error::InvalidParameter);
                }
                out.le_u16(*acl_mtu)?;
                out.u8(*sco_mtu)?;
                out.le_u16(*acl_packets)?;
                out.le_u16(*sco_packets)?;
            }
            Self::HostNumberOfCompletedPackets { handle, count } => {
                out.u8(1)?;
                out.le_u16(handle.raw())?;
                out.le_u16(*count)?;
            }
            Self::Inquiry {
                lap,
                duration,
                max_responses,
            } => {
                if !(INQUIRY_LAP_MIN..=INQUIRY_LAP_MAX).contains(lap)
                    || !(INQUIRY_LENGTH_MIN..=INQUIRY_LENGTH_MAX).contains(duration)
                {
                    return Err(Error::InvalidParameter);
                }
                let lap = lap.to_le_bytes();
                out.bytes(&lap[..3])?;
                out.u8(*duration)?;
                out.u8(*max_responses)?;
            }
            Self::RemoteNameRequest {
                addr,
                page_scan_repetition_mode,
                clock_offset,
            } => {
                out.addr(*addr)?;
                out.u8(*page_scan_repetition_mode)?;
                out.u8(0)?;
                out.le_u16(*clock_offset)?;
            }
            Self::RemoteNameRequestCancel(addr) => out.addr(*addr)?,
            Self::CreateConnection {
                addr,
                packet_type,
                page_scan_repetition_mode,
                clock_offset,
                allow_role_switch,
            } => {
                out.addr(*addr)?;
                out.le_u16(*packet_type)?;
                out.u8(*page_scan_repetition_mode)?;
                out.u8(0)?;
                out.le_u16(*clock_offset)?;
                out.u8(u8::from(*allow_role_switch))?;
            }
            Self::CreateConnectionCancel(addr) => out.addr(*addr)?,
            Self::AcceptConnectionRequest { addr, role } => {
                out.addr(*addr)?;
                out.u8(role.to_hci())?;
            }
            Self::RejectConnectionRequest { addr, reason } => {
                out.addr(*addr)?;
                out.u8(reason.raw())?;
            }
            Self::ChangeConnectionPacketType {
                handle,
                packet_type,
            } => {
                if packet_type & !ScoParams::CHANGE_PACKET_TYPE_DEFINED_MASK != 0 {
                    return Err(Error::InvalidParameter);
                }
                out.le_u16(handle.raw())?;
                out.le_u16(*packet_type)?;
            }
            Self::SetupSynchronousConnection {
                handle,
                transmit_bandwidth,
                receive_bandwidth,
                max_latency,
                voice_setting,
                retransmission_effort,
                packet_type,
            } => {
                validate_basic_synchronous_parameters(*max_latency, *voice_setting, *packet_type)?;
                out.le_u16(handle.raw())?;
                out.le_u32(*transmit_bandwidth)?;
                out.le_u32(*receive_bandwidth)?;
                out.le_u16(*max_latency)?;
                out.le_u16(voice_setting.raw())?;
                out.u8(retransmission_effort.to_hci())?;
                out.le_u16(*packet_type)?;
            }
            Self::AcceptSynchronousConnectionRequest {
                addr,
                transmit_bandwidth,
                receive_bandwidth,
                max_latency,
                voice_setting,
                retransmission_effort,
                packet_type,
            } => {
                validate_basic_synchronous_parameters(*max_latency, *voice_setting, *packet_type)?;
                out.addr(*addr)?;
                out.le_u32(*transmit_bandwidth)?;
                out.le_u32(*receive_bandwidth)?;
                out.le_u16(*max_latency)?;
                out.le_u16(voice_setting.raw())?;
                out.u8(retransmission_effort.to_hci())?;
                out.le_u16(*packet_type)?;
            }
            Self::RejectSynchronousConnectionRequest { addr, reason } => {
                out.addr(*addr)?;
                out.u8(reason.raw())?;
            }
            Self::EnhancedSetupSynchronousConnection { handle, params } => {
                out.le_u16(handle.raw())?;
                encode_esco_parameters(out, *params)?;
            }
            Self::EnhancedAcceptSynchronousConnectionRequest { addr, params } => {
                out.addr(*addr)?;
                encode_esco_parameters(out, *params)?;
            }
            Self::WriteVoiceSetting(voice_setting) => {
                voice_setting.validate()?;
                out.le_u16(voice_setting.raw())?;
            }
            Self::Disconnect { handle, reason } => {
                out.le_u16(handle.raw())?;
                out.u8(reason.raw())?;
            }
            Self::ReadRemoteSupportedFeatures(handle)
            | Self::ReadRemoteVersionInformation(handle)
            | Self::ReadClockOffset(handle)
            | Self::RoleDiscovery(handle)
            | Self::AuthenticationRequested(handle)
            | Self::ReadEncryptionKeySize(handle) => out.le_u16(handle.raw())?,
            Self::ReadRemoteExtendedFeatures {
                handle,
                page_number,
            } => {
                out.le_u16(handle.raw())?;
                out.u8(*page_number)?;
            }
            Self::SetConnectionEncryption { handle, enable } => {
                out.le_u16(handle.raw())?;
                out.u8(u8::from(*enable))?;
            }
            Self::LinkKeyRequestReply { addr, key } => {
                out.addr(*addr)?;
                out.bytes(key.as_bytes())?;
            }
            Self::LinkKeyRequestNegativeReply(addr) => out.addr(*addr)?,
            Self::PinCodeRequestReply { addr, pin } => {
                out.addr(*addr)?;
                out.u8(pin.len() as u8)?;
                out.bytes(pin.as_bytes())?;
                out.zeros(PinCode::MAX_LEN - pin.len())?;
            }
            Self::PinCodeRequestNegativeReply(addr) => out.addr(*addr)?,
            Self::IoCapabilityRequestReply {
                addr,
                io_capability,
                oob_data_present,
                authentication_requirements,
            } => {
                out.addr(*addr)?;
                out.u8(io_capability.to_hci())?;
                out.u8(oob_data_present.raw())?;
                out.u8((*authentication_requirements).raw())?;
            }
            Self::IoCapabilityRequestNegativeReply { addr, reason } => {
                out.addr(*addr)?;
                out.u8(reason.raw())?;
            }
            Self::UserConfirmationRequestReply(addr)
            | Self::UserConfirmationRequestNegativeReply(addr)
            | Self::UserPasskeyRequestNegativeReply(addr)
            | Self::RemoteOobDataRequestNegativeReply(addr) => out.addr(*addr)?,
            Self::UserPasskeyRequestReply { addr, passkey } => {
                out.addr(*addr)?;
                out.le_u32(passkey.raw())?;
            }
            Self::RemoteOobDataRequestReply { addr, c, r } => {
                out.addr(*addr)?;
                out.bytes(c)?;
                out.bytes(r)?;
            }
            Self::RemoteOobExtendedDataRequestReply {
                addr,
                c_192,
                r_192,
                c_256,
                r_256,
            } => {
                out.addr(*addr)?;
                out.bytes(c_192)?;
                out.bytes(r_192)?;
                out.bytes(c_256)?;
                out.bytes(r_256)?;
            }
        }
        Ok(())
    }
}

fn validate_basic_synchronous_parameters(
    max_latency: u16,
    voice_setting: VoiceSetting,
    packet_type: u16,
) -> Result<(), Error> {
    voice_setting.validate()?;
    if !ScoParams::max_latency_valid(max_latency)
        || !ScoParams::packet_type_bits_valid(packet_type)
        || packet_type & (ScoParams::SCO_PACKET_VALID_MASK | ScoParams::ESCO_PACKET_VALID_MASK) == 0
    {
        return Err(Error::InvalidParameter);
    }
    Ok(())
}

fn encode_esco_parameters(out: &mut Writer<'_>, params: ScoParams) -> Result<(), Error> {
    // The enhanced commands have no basic-parameter fallback: a fabricated block
    // would carry a zero codec frame size, outside the 0x0001..=0xFFFF range
    // required by Vol 4 Part E 7.1.45/7.1.46.
    let Some(esco) = params.esco else {
        return Err(Error::InvalidParameter);
    };
    // Vol 4 Part E 7.1.45/7.1.46: drop a hand-built block that violates the
    // parameter constraints instead of emitting invalid bytes.
    params.validate()?;

    out.le_u32(esco.transmit_bandwidth)?;
    out.le_u32(esco.receive_bandwidth)?;
    out.bytes(&esco.transmit_coding_format.to_hci_bytes())?;
    out.bytes(&esco.receive_coding_format.to_hci_bytes())?;
    out.le_u16(esco.transmit_codec_frame_size)?;
    out.le_u16(esco.receive_codec_frame_size)?;
    out.le_u32(esco.input_bandwidth)?;
    out.le_u32(esco.output_bandwidth)?;
    out.bytes(&esco.input_coding_format.to_hci_bytes())?;
    out.bytes(&esco.output_coding_format.to_hci_bytes())?;
    out.le_u16(esco.input_coded_data_size)?;
    out.le_u16(esco.output_coded_data_size)?;
    out.u8(esco.input_pcm_data_format)?;
    out.u8(esco.output_pcm_data_format)?;
    out.u8(esco.input_pcm_sample_payload_msb_position)?;
    out.u8(esco.output_pcm_sample_payload_msb_position)?;
    out.u8(esco.input_data_path.raw())?;
    out.u8(esco.output_data_path.raw())?;
    out.u8(esco.input_transport_unit_size)?;
    out.u8(esco.output_transport_unit_size)?;
    out.le_u16(esco.max_latency)?;
    out.le_u16(params.packet_type)?;
    out.u8(esco.retransmission_effort.to_hci())?;
    Ok(())
}

/// HCI-typed write helpers on the shared wire cursor.
trait HciWriter {
    fn addr(&mut self, addr: BdAddr) -> Result<(), Error>;
}

impl HciWriter for Writer<'_> {
    fn addr(&mut self, addr: BdAddr) -> Result<(), Error> {
        self.bytes(&addr.octets())?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{sco::DataPath, sco::EscoParams};

    fn encoded<'a>(command: &Command, buffer: &'a mut [u8]) -> &'a [u8] {
        let len = command.encode(buffer).unwrap();
        &buffer[..len]
    }

    #[test]
    fn reset_encoding() {
        let mut buffer = [0u8; 8];
        assert_eq!(encoded(&Command::Reset, &mut buffer), &[0x03, 0x0c, 0x00]);
    }

    #[test]
    fn write_scan_enable_encoding() {
        let mut buffer = [0u8; 8];
        assert_eq!(
            encoded(&Command::WriteScanEnable(ScanEnable::Both), &mut buffer),
            &[0x1a, 0x0c, 0x01, 0x03]
        );
    }

    #[test]
    fn write_scan_activity_encoding() {
        let activity = ScanActivity::new(0x0800, 0x0012).unwrap();
        let mut buffer = [0u8; 8];
        assert_eq!(
            encoded(&Command::WriteInquiryScanActivity(activity), &mut buffer),
            &[0x1e, 0x0c, 0x04, 0x00, 0x08, 0x12, 0x00]
        );
        assert_eq!(
            encoded(&Command::WritePageScanActivity(activity), &mut buffer),
            &[0x1c, 0x0c, 0x04, 0x00, 0x08, 0x12, 0x00]
        );
    }

    #[test]
    fn write_scan_type_encoding() {
        let mut buffer = [0u8; 8];
        assert_eq!(
            encoded(
                &Command::WriteInquiryScanType(ScanType::Interlaced),
                &mut buffer
            ),
            &[0x43, 0x0c, 0x01, 0x01]
        );
        assert_eq!(
            encoded(&Command::WritePageScanType(ScanType::Standard), &mut buffer),
            &[0x47, 0x0c, 0x01, 0x00]
        );
    }

    #[test]
    fn scan_activity_rejects_out_of_range_values() {
        // Interval must be even and at least 0x0012.
        assert_eq!(
            ScanActivity::new(0x0011, 0x0011),
            Err(Error::InvalidParameter)
        );
        assert_eq!(
            ScanActivity::new(0x0013, 0x0012),
            Err(Error::InvalidParameter)
        );
        assert_eq!(
            ScanActivity::new(0x1002, 0x0012),
            Err(Error::InvalidParameter)
        );
        // Window must be at least 0x0011 and no larger than the interval.
        assert_eq!(
            ScanActivity::new(0x0020, 0x0010),
            Err(Error::InvalidParameter)
        );
        assert_eq!(
            ScanActivity::new(0x0020, 0x0022),
            Err(Error::InvalidParameter)
        );

        let activity = ScanActivity::new(0x0012, 0x0011).unwrap();
        assert_eq!(activity.interval(), 0x0012);
        assert_eq!(activity.window(), 0x0011);
    }

    #[test]
    fn set_controller_to_host_flow_control_encodes_the_two_bit_mask() {
        for (mode, raw) in [
            (FlowControlEnable::Off, 0x00),
            (FlowControlEnable::Acl, 0x01),
            (FlowControlEnable::Synchronous, 0x02),
            (FlowControlEnable::Both, 0x03),
        ] {
            let mut buffer = [0u8; 8];
            let packet = encoded(&Command::SetControllerToHostFlowControl(mode), &mut buffer);
            assert_eq!(packet, &[0x31, 0x0c, 0x01, raw], "{mode:?}");
            assert_eq!(FlowControlEnable::from_hci(raw), Some(mode));
        }
    }

    #[test]
    fn inquiry_encoding() {
        let mut buffer = [0u8; 16];
        let command = Command::Inquiry {
            lap: 0x9e8b33,
            duration: 0x08,
            max_responses: 0,
        };
        assert_eq!(
            encoded(&command, &mut buffer),
            &[0x01, 0x04, 0x05, 0x33, 0x8b, 0x9e, 0x08, 0x00]
        );
    }

    #[test]
    fn inquiry_rejects_out_of_range_lap_and_duration() {
        let mut buffer = [0u8; 16];
        for (lap, duration) in [
            (0x009e_8aff, 0x08),
            (0x009e_8b40, 0x08),
            (0x019e_8b33, 0x08),
            (0x0000_0000, 0x08),
            (0x009e_8b33, 0x00),
            (0x009e_8b33, 0x31),
            (0x009e_8b33, 0xff),
        ] {
            let command = Command::Inquiry {
                lap,
                duration,
                max_responses: 0,
            };
            assert_eq!(
                command.encode(&mut buffer),
                Err(Error::InvalidParameter),
                "lap=0x{lap:06x} duration=0x{duration:02x}"
            );
        }

        for (lap, duration) in [(0x009e_8b00, 0x01), (0x009e_8b3f, 0x30)] {
            let command = Command::Inquiry {
                lap,
                duration,
                max_responses: 0xff,
            };
            assert!(command.encode(&mut buffer).is_ok());
        }
    }

    #[test]
    fn timeout_and_host_buffer_size_commands_validate_ranges() {
        let mut buffer = [0u8; 16];
        assert_eq!(
            Command::WritePageTimeout(0).encode(&mut buffer),
            Err(Error::InvalidParameter)
        );
        for timeout in [1, u16::MAX] {
            assert!(
                Command::WritePageTimeout(timeout)
                    .encode(&mut buffer)
                    .is_ok()
            );
        }
        for timeout in [0, 0xb541, u16::MAX] {
            assert_eq!(
                Command::WriteConnectionAcceptTimeout(timeout).encode(&mut buffer),
                Err(Error::InvalidParameter)
            );
        }
        for timeout in [1, 0xb540] {
            assert!(
                Command::WriteConnectionAcceptTimeout(timeout)
                    .encode(&mut buffer)
                    .is_ok()
            );
        }

        for (acl_mtu, sco_mtu, acl_packets) in [(0, 1, 1), (1, 0, 1), (1, 1, 0)] {
            let command = Command::HostBufferSize {
                acl_mtu,
                sco_mtu,
                acl_packets,
                sco_packets: 0,
            };
            assert_eq!(command.encode(&mut buffer), Err(Error::InvalidParameter));
        }
        let valid = Command::HostBufferSize {
            acl_mtu: 1,
            sco_mtu: 1,
            acl_packets: 1,
            sco_packets: 0,
        };
        assert!(valid.encode(&mut buffer).is_ok());
    }

    #[test]
    fn write_link_supervision_timeout_encoding() {
        let mut buffer = [0u8; 8];
        let command = Command::WriteLinkSupervisionTimeout {
            handle: ConnHandle::new(0x0123).unwrap(),
            timeout: 0x2000,
        };
        assert_eq!(
            encoded(&command, &mut buffer),
            &[0x37, 0x0c, 0x04, 0x23, 0x01, 0x00, 0x20]
        );
    }

    #[test]
    fn read_encryption_key_size_encoding() {
        let mut buffer = [0u8; 8];
        let command = Command::ReadEncryptionKeySize(ConnHandle::new(0x0123).unwrap());
        // Opcode 0x1408 (OGF Status Parameters, OCF 0x08), parameter length 2.
        assert_eq!(
            encoded(&command, &mut buffer),
            &[0x08, 0x14, 0x02, 0x23, 0x01]
        );
    }

    #[test]
    fn create_connection_encoding() {
        let mut buffer = [0u8; 32];
        let command = Command::CreateConnection {
            addr: BdAddr::new([0x06, 0x05, 0x04, 0x03, 0x02, 0x01]),
            packet_type: crate::gap::BR_EDR_ACL_PACKET_TYPES,
            page_scan_repetition_mode: 0x01,
            clock_offset: 0x1234,
            allow_role_switch: true,
        };
        assert_eq!(
            encoded(&command, &mut buffer),
            &[
                0x05, 0x04, 0x0d, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01, 0x18, 0xcc, 0x01, 0x00, 0x34,
                0x12, 0x01,
            ]
        );
    }

    #[test]
    fn local_name_is_null_padded() {
        let mut name = String::new();
        name.push_str("hi").unwrap();
        let mut buffer = [0u8; 260];
        let packet = encoded(&Command::WriteLocalName(name), &mut buffer);
        assert_eq!(packet[0..2], [0x13, 0x0c]);
        assert_eq!(packet[2], 248);
        assert_eq!(&packet[3..5], b"hi");
        assert!(packet[5..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn extended_inquiry_response_encoding() {
        let mut data = [0u8; 240];
        data[..3].copy_from_slice(&[0x02, 0x01, 0x06]);
        let mut buffer = [0u8; 260];
        let packet = encoded(
            &Command::WriteExtendedInquiryResponse {
                fec_required: true,
                data,
            },
            &mut buffer,
        );
        assert_eq!(packet[0..2], [0x52, 0x0c]);
        assert_eq!(packet[2], 241);
        assert_eq!(packet[3], 1);
        assert_eq!(&packet[4..7], &[0x02, 0x01, 0x06]);
        assert!(packet[7..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn link_key_reply_encoding() {
        let mut buffer = [0u8; 32];
        let command = Command::LinkKeyRequestReply {
            addr: BdAddr::new([1, 2, 3, 4, 5, 6]),
            key: LinkKey::new([0xaa; 16]),
        };
        let packet = encoded(&command, &mut buffer);
        assert_eq!(packet[0..2], [0x0b, 0x04]);
        assert_eq!(packet[2], 22);
        assert_eq!(&packet[3..9], &[1, 2, 3, 4, 5, 6]);
        assert_eq!(&packet[9..25], &[0xaa; 16]);
    }

    #[test]
    fn pin_reply_encoding_pads_pin() {
        let mut buffer = [0u8; 32];
        let command = Command::PinCodeRequestReply {
            addr: BdAddr::new([1, 2, 3, 4, 5, 6]),
            pin: PinCode::new(b"1234").unwrap(),
        };
        let packet = encoded(&command, &mut buffer);
        assert_eq!(packet[0..2], [0x0d, 0x04]);
        assert_eq!(packet[2], 23);
        assert_eq!(packet[9], 4);
        assert_eq!(&packet[10..14], b"1234");
        assert!(packet[14..].iter().all(|byte| *byte == 0));
    }

    #[test]
    fn pin_reply_length_stays_in_spec_range() {
        let mut buffer = [0u8; 32];
        let command = Command::PinCodeRequestReply {
            addr: BdAddr::new([1, 2, 3, 4, 5, 6]),
            pin: PinCode::new(&[0xaa; PinCode::MAX_LEN]).unwrap(),
        };
        let packet = encoded(&command, &mut buffer);
        assert_eq!(packet[2], 23);
        assert_eq!(packet[9], 0x10);
        assert_eq!(&packet[10..26], &[0xaa; PinCode::MAX_LEN]);
    }

    #[test]
    fn io_capability_reply_encodes_defined_br_edr_values() {
        for (capability, raw) in [
            (IoCapabilities::DisplayOnly, 0x00),
            (IoCapabilities::DisplayYesNo, 0x01),
            (IoCapabilities::KeyboardOnly, 0x02),
            (IoCapabilities::NoInputNoOutput, 0x03),
        ] {
            let mut buffer = [0u8; 16];
            let command = Command::IoCapabilityRequestReply {
                addr: BdAddr::new([1, 2, 3, 4, 5, 6]),
                io_capability: capability,
                oob_data_present: OobDataPresent::NONE,
                authentication_requirements: AuthenticationRequirements::from_hci(0x05),
            };
            let packet = encoded(&command, &mut buffer);
            assert_eq!(packet[0..2], [0x2b, 0x04]);
            assert_eq!(packet[2], 9);
            assert_eq!(&packet[3..9], &[1, 2, 3, 4, 5, 6]);
            assert_eq!(packet[9], raw, "{capability:?}");
            assert_eq!(packet[10], 0x00);
            assert_eq!(packet[11], 0x05);
        }
    }

    #[test]
    fn io_capability_reply_encodes_the_oob_mask() {
        for (oob, raw) in [
            (OobDataPresent::NONE, 0x00),
            (OobDataPresent::P192, 0x01),
            (OobDataPresent::P256, 0x02),
            (OobDataPresent::BOTH, 0x03),
        ] {
            let mut buffer = [0u8; 16];
            let command = Command::IoCapabilityRequestReply {
                addr: BdAddr::new([1, 2, 3, 4, 5, 6]),
                io_capability: IoCapabilities::NoInputNoOutput,
                oob_data_present: oob,
                authentication_requirements: AuthenticationRequirements::from_hci(0x05),
            };
            let packet = encoded(&command, &mut buffer);
            assert_eq!(packet[10], raw, "{oob:?}");
        }
    }

    #[test]
    fn user_passkey_request_reply_encodes_the_numeric_value() {
        let mut buffer = [0u8; 16];
        let command = Command::UserPasskeyRequestReply {
            addr: BdAddr::new([1, 2, 3, 4, 5, 6]),
            passkey: Passkey::new(999_999).unwrap(),
        };
        let packet = encoded(&command, &mut buffer);
        // Opcode 0x042e (OGF Link Control, OCF 0x2e), parameter length 10.
        assert_eq!(
            packet,
            &[0x2e, 0x04, 0x0a, 1, 2, 3, 4, 5, 6, 0x3f, 0x42, 0x0f, 0x00]
        );
    }

    #[test]
    fn remote_oob_extended_reply_encoding() {
        let mut buffer = [0u8; 73];
        let command = Command::RemoteOobExtendedDataRequestReply {
            addr: BdAddr::new([1, 2, 3, 4, 5, 6]),
            c_192: [0x11; 16],
            r_192: [0x22; 16],
            c_256: [0x33; 16],
            r_256: [0x44; 16],
        };
        let packet = encoded(&command, &mut buffer);
        // Opcode 0x0445 (OGF Link Control, OCF 0x45), parameter length 70.
        assert_eq!(packet[0..2], [0x45, 0x04]);
        assert_eq!(packet[2], 70);
        assert_eq!(&packet[3..9], &[1, 2, 3, 4, 5, 6]);
        assert_eq!(&packet[9..25], &[0x11; 16]);
        assert_eq!(&packet[25..41], &[0x22; 16]);
        assert_eq!(&packet[41..57], &[0x33; 16]);
        assert_eq!(&packet[57..73], &[0x44; 16]);
    }

    #[test]
    fn buffer_too_small_is_reported() {
        let mut buffer = [0u8; 2];
        assert_eq!(
            Command::Reset.encode(&mut buffer),
            Err(Error::BufferTooSmall)
        );
    }

    #[test]
    fn change_connection_packet_type_encoding() {
        let handle = ConnHandle::new(0x0002).unwrap();
        let command = Command::ChangeConnectionPacketType {
            handle,
            packet_type: 0x0060,
        };
        let mut packet = [0u8; 16];
        let len = command.encode(&mut packet).unwrap();
        assert_eq!(command.opcode(), 0x040f);
        assert_eq!(len, 7);
        assert_eq!(&packet[..len], &[0x0f, 0x04, 0x04, 0x02, 0x00, 0x60, 0x00]);

        // Bit 0 is reserved in every Link_Type table of §7.1.14.
        let invalid = Command::ChangeConnectionPacketType {
            handle,
            packet_type: 0x0021,
        };
        assert_eq!(invalid.encode(&mut packet), Err(Error::InvalidParameter));
    }

    #[test]
    fn setup_synchronous_connection_encoding() {
        let mut buffer = [0u8; 32];
        let command = Command::SetupSynchronousConnection {
            handle: ConnHandle::new(0x0123).unwrap(),
            transmit_bandwidth: 8_000,
            receive_bandwidth: 8_000,
            max_latency: 0xffff,
            voice_setting: VoiceSetting::CVSD,
            retransmission_effort: RetransmissionEffort::None,
            packet_type: 0x0004,
        };
        assert_eq!(
            encoded(&command, &mut buffer),
            &[
                0x28, 0x04, 0x11, 0x23, 0x01, 0x40, 0x1f, 0x00, 0x00, 0x40, 0x1f, 0x00, 0x00, 0xff,
                0xff, 0x60, 0x00, 0x00, 0x04, 0x00,
            ]
        );
    }

    #[test]
    fn sco_routing_encodes_the_broadcom_vendor_command() {
        let mut buffer = [0u8; 8];
        assert_eq!(
            encoded(
                &Command::WriteScoPcmIntParam(ScoPcmIntParams::HCI_TRANSPORT),
                &mut buffer
            ),
            &[0x1c, 0xfc, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00]
        );
    }

    #[test]
    fn synchronous_flow_control_enable_encodes() {
        let mut buffer = [0u8; 8];
        assert_eq!(
            encoded(
                &Command::WriteSynchronousFlowControlEnable(true),
                &mut buffer
            ),
            &[0x2f, 0x0c, 0x01, 0x01]
        );
        assert_eq!(
            encoded(
                &Command::WriteSynchronousFlowControlEnable(false),
                &mut buffer
            ),
            &[0x2f, 0x0c, 0x01, 0x00]
        );
    }

    #[test]
    fn enhanced_synchronous_connection_uses_esco_parameters() {
        let mut buffer = [0u8; 64];
        let params = ScoParams::transparent_esco(EscoParams::transparent(
            8_000,
            60,
            0xffff,
            RetransmissionEffort::OptimizeLinkQuality,
        ));
        let command = Command::EnhancedSetupSynchronousConnection {
            handle: ConnHandle::new(0x0123).unwrap(),
            params,
        };

        assert_eq!(
            command.opcode(),
            codes::op::ENHANCED_SETUP_SYNCHRONOUS_CONNECTION
        );
        // 2-octet handle plus the 55-octet eSCO block and the 2-octet packet
        // type that sits between Max_Latency and Retransmission_Effort.
        assert_eq!(command.parameter_len(), 59);

        let packet = encoded(&command, &mut buffer);
        assert_eq!(packet.len(), 62);
        assert_eq!(&packet[..5], &[0x3d, 0x04, 0x3b, 0x23, 0x01]);
        assert_eq!(&packet[5..9], &8_000u32.to_le_bytes());
        assert_eq!(&packet[13..18], &[0x03, 0x00, 0x00, 0x00, 0x00]);
        // Max_Latency, Packet_Type, then Retransmission_Effort.
        assert_eq!(&packet[57..62], &[0xff, 0xff, 0x88, 0x03, 0x02]);
    }

    #[test]
    fn enhanced_synchronous_connection_uses_zero_transport_unit_sizes() {
        let mut buffer = [0u8; 72];
        let params = ScoParams::transparent_esco(EscoParams::transparent(
            8_000,
            60,
            0xffff,
            RetransmissionEffort::OptimizeLinkQuality,
        ));

        let setup = Command::EnhancedSetupSynchronousConnection {
            handle: ConnHandle::new(0x0123).unwrap(),
            params,
        };
        let packet = encoded(&setup, &mut buffer);
        // The 2-octet handle occupies 3..5, so the eSCO block starts at 5;
        // Input/Output_Transport_Unit_Size are its 51st and 52nd fields.
        assert_eq!(&packet[3..5], &[0x23, 0x01]);
        assert_eq!(&packet[55..57], &[0x00, 0x00]);

        let accept = Command::EnhancedAcceptSynchronousConnectionRequest {
            addr: BdAddr::NULL,
            params,
        };
        let packet = encoded(&accept, &mut buffer);
        // The BD_ADDR occupies 3..9, so the eSCO block starts at 9.
        assert_eq!(&packet[3..9], &[0; 6]);
        assert_eq!(&packet[59..61], &[0x00, 0x00]);
        assert_eq!(packet.len(), 66);
    }

    #[test]
    fn enhanced_synchronous_connection_encodes_non_hci_transport_units() {
        let mut buffer = [0u8; 64];
        let mut esco =
            EscoParams::transparent(8_000, 60, 0xffff, RetransmissionEffort::OptimizeLinkQuality);
        esco.input_data_path = DataPath::new(0x01);
        esco.output_data_path = DataPath::new(0x01);
        esco.input_transport_unit_size = 16;
        esco.output_transport_unit_size = 16;
        let command = Command::EnhancedSetupSynchronousConnection {
            handle: ConnHandle::new(0x0123).unwrap(),
            params: ScoParams::transparent_esco(esco),
        };
        let packet = encoded(&command, &mut buffer);
        assert_eq!(&packet[55..57], &[16, 16]);
    }

    #[test]
    fn enhanced_synchronous_connection_rejects_invalid_transport_unit_sizes() {
        let mut buffer = [0u8; 64];
        let mut esco =
            EscoParams::transparent(8_000, 60, 0xffff, RetransmissionEffort::OptimizeLinkQuality);
        esco.input_transport_unit_size = 1;
        esco.output_transport_unit_size = 1;
        let command = Command::EnhancedSetupSynchronousConnection {
            handle: ConnHandle::new(0x0123).unwrap(),
            params: ScoParams::transparent_esco(esco),
        };
        assert_eq!(
            command.encode(&mut buffer),
            Err(Error::InvalidParameter),
            "HCI data path requires zero transport unit sizes"
        );
    }

    #[test]
    fn basic_synchronous_connection_rejects_invalid_parameters() {
        let mut buffer = [0u8; 32];
        let setup = |max_latency, voice_setting, packet_type| Command::SetupSynchronousConnection {
            handle: ConnHandle::new(0x0123).unwrap(),
            transmit_bandwidth: 8_000,
            receive_bandwidth: 8_000,
            max_latency,
            voice_setting,
            retransmission_effort: RetransmissionEffort::None,
            packet_type,
        };
        assert_eq!(
            setup(0xffff, VoiceSetting::new(0x0300), 0x0004).encode(&mut buffer),
            Err(Error::InvalidParameter)
        );
        assert_eq!(
            setup(0x0003, VoiceSetting::CVSD, 0x0004).encode(&mut buffer),
            Err(Error::InvalidParameter)
        );
        assert_eq!(
            setup(0xffff, VoiceSetting::CVSD, 0).encode(&mut buffer),
            Err(Error::InvalidParameter)
        );
        // Bits 10-15 of Packet_Type are reserved for future use.
        assert_eq!(
            setup(0xffff, VoiceSetting::CVSD, 0x0404).encode(&mut buffer),
            Err(Error::InvalidParameter)
        );

        let accept = Command::AcceptSynchronousConnectionRequest {
            addr: BdAddr::NULL,
            transmit_bandwidth: 8_000,
            receive_bandwidth: 8_000,
            max_latency: 0xffff,
            voice_setting: VoiceSetting::new(0x0300),
            retransmission_effort: RetransmissionEffort::None,
            packet_type: 0x0004,
        };
        assert_eq!(accept.encode(&mut buffer), Err(Error::InvalidParameter));
        let accept = Command::AcceptSynchronousConnectionRequest {
            addr: BdAddr::NULL,
            transmit_bandwidth: 8_000,
            receive_bandwidth: 8_000,
            max_latency: 0xffff,
            voice_setting: VoiceSetting::CVSD,
            retransmission_effort: RetransmissionEffort::None,
            packet_type: 0x0404,
        };
        assert_eq!(accept.encode(&mut buffer), Err(Error::InvalidParameter));
        assert_eq!(
            Command::WriteVoiceSetting(VoiceSetting::new(0x0400)).encode(&mut buffer),
            Err(Error::InvalidParameter)
        );
    }

    #[test]
    fn enhanced_synchronous_connection_rejects_invalid_esco_constraints() {
        let mut buffer = [0u8; 72];
        let mut esco =
            EscoParams::transparent(8_000, 60, 0xffff, RetransmissionEffort::OptimizeLinkQuality);
        esco.transmit_codec_frame_size = 0;
        let command = Command::EnhancedSetupSynchronousConnection {
            handle: ConnHandle::new(0x0123).unwrap(),
            params: ScoParams::transparent_esco(esco),
        };
        assert_eq!(command.encode(&mut buffer), Err(Error::InvalidParameter));

        let esco =
            EscoParams::transparent(8_000, 60, 0xffff, RetransmissionEffort::OptimizeLinkQuality);
        let mut params = ScoParams::transparent_esco(esco);
        params.packet_type |= 0x0400;
        let command = Command::EnhancedSetupSynchronousConnection {
            handle: ConnHandle::new(0x0123).unwrap(),
            params,
        };
        assert_eq!(command.encode(&mut buffer), Err(Error::InvalidParameter));
    }

    #[test]
    fn enhanced_synchronous_connection_requires_esco_parameters() {
        let mut buffer = [0u8; 72];
        let params = ScoParams::default();
        assert_eq!(params.esco, None, "default SCO parameters are basic");

        let setup = Command::EnhancedSetupSynchronousConnection {
            handle: ConnHandle::new(0x0123).unwrap(),
            params,
        };
        assert_eq!(setup.encode(&mut buffer), Err(Error::InvalidParameter));

        let accept = Command::EnhancedAcceptSynchronousConnectionRequest {
            addr: BdAddr::NULL,
            params,
        };
        assert_eq!(accept.encode(&mut buffer), Err(Error::InvalidParameter));
    }

    #[test]
    fn opcode_and_lengths_are_consistent() {
        let esco = ScoParams::transparent_esco(EscoParams::transparent(
            8_000,
            60,
            0xffff,
            RetransmissionEffort::OptimizeLinkQuality,
        ));
        let commands = [
            Command::Reset,
            Command::ReadLocalVersionInformation,
            Command::ReadBdAddr,
            Command::ReadBufferSize,
            Command::ReadLocalSupportedCommands,
            Command::ReadLocalSupportedFeatures,
            Command::ReadLocalExtendedFeatures { page_number: 2 },
            Command::SetEventMask(0),
            Command::SetEventMaskPage2(0),
            Command::WriteLocalName(String::new()),
            Command::WriteClassOfDevice(ClassOfDevice::UNSPECIFIED),
            Command::WriteExtendedInquiryResponse {
                fec_required: false,
                data: [0; 240],
            },
            Command::WriteScanEnable(ScanEnable::None),
            Command::WriteInquiryScanActivity(ScanActivity::new(0x0800, 0x0012).unwrap()),
            Command::WritePageScanActivity(ScanActivity::new(0x0800, 0x0012).unwrap()),
            Command::WriteInquiryScanType(ScanType::Interlaced),
            Command::WritePageScanType(ScanType::Standard),
            Command::WriteInquiryMode(InquiryMode::RssiAndExtended),
            Command::WritePageTimeout(0x2000),
            Command::WriteConnectionAcceptTimeout(0x1fa0),
            Command::WriteLinkSupervisionTimeout {
                handle: ConnHandle::new(1).unwrap(),
                timeout: 0x2000,
            },
            Command::WriteSimplePairingMode(false),
            Command::WriteSecureConnectionsHostSupport(false),
            Command::WriteAuthenticationEnable(false),
            Command::SetControllerToHostFlowControl(FlowControlEnable::Off),
            Command::HostBufferSize {
                acl_mtu: 1021,
                sco_mtu: 64,
                acl_packets: 8,
                sco_packets: 0,
            },
            Command::HostNumberOfCompletedPackets {
                handle: ConnHandle::new(1).unwrap(),
                count: 0,
            },
            Command::WriteSynchronousFlowControlEnable(true),
            Command::WriteScoPcmIntParam(ScoPcmIntParams::HCI_TRANSPORT),
            Command::InquiryCancel,
            Command::ReadVoiceSetting,
            Command::WriteVoiceSetting(VoiceSetting::CVSD),
            Command::SetupSynchronousConnection {
                handle: ConnHandle::new(1).unwrap(),
                transmit_bandwidth: 8_000,
                receive_bandwidth: 8_000,
                max_latency: 0xffff,
                voice_setting: VoiceSetting::CVSD,
                retransmission_effort: RetransmissionEffort::None,
                packet_type: 0x20,
            },
            Command::AcceptSynchronousConnectionRequest {
                addr: BdAddr::NULL,
                transmit_bandwidth: 8_000,
                receive_bandwidth: 8_000,
                max_latency: 0xffff,
                voice_setting: VoiceSetting::CVSD,
                retransmission_effort: RetransmissionEffort::None,
                packet_type: 0x20,
            },
            Command::RejectSynchronousConnectionRequest {
                addr: BdAddr::NULL,
                reason: HostRejectReason::REJECTED_DUE_TO_LIMITED_RESOURCES,
            },
            Command::EnhancedSetupSynchronousConnection {
                handle: ConnHandle::new(1).unwrap(),
                params: esco,
            },
            Command::EnhancedAcceptSynchronousConnectionRequest {
                addr: BdAddr::NULL,
                params: esco,
            },
            Command::ReadEncryptionKeySize(ConnHandle::new(1).unwrap()),
        ];

        for command in commands {
            let mut buffer = [0u8; 259];
            let len = command.encode(&mut buffer).unwrap();
            assert_eq!(len, command.encoded_len());
            assert_eq!(u16::from_le_bytes([buffer[0], buffer[1]]), command.opcode());
            assert_eq!(usize::from(buffer[2]), command.parameter_len());
        }
    }
}
