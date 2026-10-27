//! Public HID profile configuration, actions, events, and inputs.

use bt_classic_core::{
    AttributeList, BdAddr, ChannelDirection, ChannelId, ConnHandle, Event, L2capChannelParams,
    PsmPolicy, SecurityRequirements, SecurityState, Status, Uuid, sdp::SdpError,
};

use crate::error::Error;
pub use crate::hidp::{
    ControlOperation, HandshakeStatus, HidStatus, Message as HidpMessage, Protocol, ReportType,
    TransactionType,
};
use crate::sdp::{CONTROL_PSM, INTERRUPT_PSM};

/// The local role of a HID facade.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum HidRole {
    /// Opens HID control and interrupt channels to a device.
    Host,
    /// Accepts HID control and interrupt channels from a host.
    Device,
}

/// The public HID connection state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum HidState {
    /// No link or HID connection is active.
    Idle,
    /// Waiting for an ACL connection.
    WaitingForLink,
    /// Waiting for the configured link security.
    WaitingForSecurity,
    /// Discovering the device's HID service over SDP.
    Discovering,
    /// Opening the control and interrupt channels.
    Connecting,
    /// Both HID channels are open.
    Connected,
    /// The channels are being closed.
    Disconnecting,
}

/// The two L2CAP channels of one HID connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct HidChannels {
    /// The control channel (PSM `0x0011`).
    pub control: ChannelId,
    /// The interrupt channel (PSM `0x0013`).
    pub interrupt: ChannelId,
}

/// A GET_REPORT request the application must answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct HidReportRequest {
    /// The requested report type.
    pub report_type: ReportType,
    /// The requested report ID, or zero when report IDs are not used.
    pub report_id: u8,
}

/// An application-visible HID event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HidEvent<'a> {
    /// Both HID channels are open.
    Connected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The control and interrupt channels.
        channels: HidChannels,
    },
    /// An input report arrived.
    InputReport {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The report type carried by the message.
        report_type: ReportType,
        /// The report ID, or zero when report IDs are not used.
        report_id: u8,
        /// Report bytes, excluding the report ID.
        data: &'a [u8],
    },
    /// An output report arrived.
    OutputReport {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The report ID, or zero when report IDs are not used.
        report_id: u8,
        /// Report bytes, excluding the report ID.
        data: &'a [u8],
    },
    /// A feature report arrived.
    FeatureReport {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The report ID, or zero when report IDs are not used.
        report_id: u8,
        /// Report bytes, excluding the report ID.
        data: &'a [u8],
    },
    /// The host requested a report. The device answers with
    /// [`super::HidDevice::respond_report`] or
    /// [`super::HidDevice::respond_handshake`].
    ReportRequest {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The requested report.
        request: HidReportRequest,
    },
    /// A handshake response arrived.
    Handshake {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The peer's result.
        status: HandshakeStatus,
    },
    /// The protocol mode changed.
    ProtocolChanged {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The new protocol.
        protocol: Protocol,
    },
    /// The idle rate changed.
    IdleChanged {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The idle rate in 4 ms units; zero means infinite.
        idle: u8,
    },
    /// The peer removed the virtual cable.
    VirtualCableUnplug {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// The HID connection closed.
    Disconnected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// HCI disconnect reason.
        reason: Status,
    },
    /// The link does not satisfy the configured security policy.
    SecurityRequired {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Missing requirements.
        requirements: SecurityRequirements,
    },
    /// A recoverable or terminal profile error.
    Error(Error),
}

/// A normalised core event forwarded to the profile.
#[derive(Clone, Copy, Debug)]
pub enum HidInput<'a> {
    /// An ACL link was established.
    Connected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Peer address.
        addr: BdAddr,
    },
    /// The peer requested an inbound L2CAP channel.
    L2capChannelRequest {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Local channel identifier.
        cid: ChannelId,
        /// Requested PSM.
        psm: u16,
    },
    /// An L2CAP channel completed configuration.
    L2capChannelOpened {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Local channel identifier.
        cid: ChannelId,
        /// Channel PSM.
        psm: u16,
        /// Peer receive MTU.
        mtu: u16,
        /// Whether the local stack opened the channel or accepted it.
        direction: ChannelDirection,
    },
    /// A complete L2CAP SDU was received.
    L2capData {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Local channel identifier.
        cid: ChannelId,
        /// SDU bytes.
        data: &'a [u8],
    },
    /// An L2CAP channel closed.
    L2capChannelClosed {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Local channel identifier.
        cid: ChannelId,
        /// HCI disconnect reason.
        reason: Status,
    },
    /// An L2CAP channel has room for another SDU.
    L2capTxReady {
        /// Local channel identifier.
        cid: ChannelId,
    },
    /// The link security changed.
    SecurityState {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Current security state.
        state: SecurityState,
    },
    /// The core blocked a channel until the link is secured.
    SecurityRequired {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Missing requirements.
        requirements: SecurityRequirements,
    },
    /// The ACL link disconnected.
    Disconnected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// HCI disconnect reason.
        reason: Status,
    },
    /// An SDP service record was returned.
    SdpServiceRecord {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Record handle.
        record_handle: u32,
        /// Decoded attributes.
        attributes: AttributeList<'a>,
    },
    /// The SDP transaction completed.
    SdpComplete {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Total number of records.
        total_records: u16,
    },
    /// An SDP response is partial.
    SdpMore {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// An SDP transaction failed.
    SdpError {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Failure reason.
        error: SdpError,
    },
}

impl<'a> HidInput<'a> {
    /// Maps a core event to the HID facade input it affects.
    ///
    /// Events that no HID facade consumes return `None`.
    pub fn from_event(event: &Event<'a>) -> Option<Self> {
        Some(match event {
            Event::Connected { handle, addr, .. } => Self::Connected {
                handle: *handle,
                addr: *addr,
            },
            Event::L2capChannelRequest { handle, cid, psm } => Self::L2capChannelRequest {
                handle: *handle,
                cid: *cid,
                psm: *psm,
            },
            Event::L2capChannelOpened {
                handle,
                cid,
                psm,
                mtu,
                direction,
            } => Self::L2capChannelOpened {
                handle: *handle,
                cid: *cid,
                psm: *psm,
                mtu: *mtu,
                direction: *direction,
            },
            Event::L2capData { handle, cid, data } => Self::L2capData {
                handle: *handle,
                cid: *cid,
                data,
            },
            Event::L2capChannelClosed {
                handle,
                cid,
                reason,
            } => Self::L2capChannelClosed {
                handle: *handle,
                cid: *cid,
                reason: *reason,
            },
            Event::L2capTxReady { cid } => Self::L2capTxReady { cid: *cid },
            Event::SecurityRequired {
                handle,
                requirements,
                ..
            } => Self::SecurityRequired {
                handle: *handle,
                requirements: *requirements,
            },
            Event::Disconnected { handle, reason, .. } => Self::Disconnected {
                handle: *handle,
                reason: *reason,
            },
            Event::SdpServiceRecord {
                handle,
                record_handle,
                attributes,
            } => Self::SdpServiceRecord {
                handle: *handle,
                record_handle: *record_handle,
                attributes: *attributes,
            },
            Event::SdpComplete {
                handle,
                total_records,
            } => Self::SdpComplete {
                handle: *handle,
                total_records: *total_records,
            },
            Event::SdpMore { handle } => Self::SdpMore { handle: *handle },
            Event::SdpError { handle, error } => Self::SdpError {
                handle: *handle,
                error: *error,
            },
            _ => return None,
        })
    }
}

/// HID host configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HidHostConfig {
    /// Required link security, or `None` to accept any link.
    pub security: Option<SecurityRequirements>,
    /// Parameters for the control channel.
    pub control_params: L2capChannelParams,
    /// Parameters for the interrupt channel.
    pub interrupt_params: L2capChannelParams,
    /// Maximum SDP response size.
    pub sdp_max_bytes: u16,
    /// Time to wait for discovery or a channel to open.
    pub connect_timeout: bt_classic_core::Duration,
    /// Time to wait for a HIDP response.
    pub response_timeout: bt_classic_core::Duration,
    /// Protocol to select after the channels open, or `None` to leave the
    /// device's current mode unchanged.
    pub protocol: Option<Protocol>,
    /// Override report-ID detection from the report descriptor.
    pub report_ids: Option<bool>,
}

impl HidHostConfig {
    /// The default configuration.
    pub const DEFAULT: Self = Self {
        security: Some(SecurityRequirements {
            authentication: true,
            encryption: true,
            mitm_protection: false,
            authorization: false,
        }),
        control_params: L2capChannelParams::basic(bt_classic_core::DEFAULT_MTU),
        interrupt_params: L2capChannelParams::basic(bt_classic_core::DEFAULT_MTU),
        sdp_max_bytes: 512,
        connect_timeout: bt_classic_core::Duration::from_secs(20),
        response_timeout: bt_classic_core::Duration::from_secs(20),
        protocol: None,
        report_ids: None,
    };

    /// Returns the PSM policy for the control channel.
    pub const fn control_psm_policy(&self) -> PsmPolicy {
        psm_policy(self.control_params, self.security)
    }

    /// Returns the PSM policy for the interrupt channel.
    pub const fn interrupt_psm_policy(&self) -> PsmPolicy {
        psm_policy(self.interrupt_params, self.security)
    }
}

impl Default for HidHostConfig {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// HID device configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HidDeviceConfig {
    /// Required link security, or `None` to accept any link.
    pub security: Option<SecurityRequirements>,
    /// Parameters for the control channel.
    pub control_params: L2capChannelParams,
    /// Parameters for the interrupt channel.
    pub interrupt_params: L2capChannelParams,
    /// The initial protocol mode.
    pub protocol: Protocol,
    /// The initial idle rate in 4 ms units; zero means infinite.
    pub idle: u8,
    /// Whether the report descriptor declares report IDs.
    pub report_ids: bool,
    /// Whether the device accepts SET_PROTOCOL with the boot protocol.
    pub supports_boot_protocol: bool,
    /// Time to wait for the application to answer a GET_REPORT.
    pub response_timeout: bt_classic_core::Duration,
}

impl HidDeviceConfig {
    /// The default configuration.
    pub const DEFAULT: Self = Self {
        security: Some(SecurityRequirements {
            authentication: true,
            encryption: true,
            mitm_protection: false,
            authorization: false,
        }),
        control_params: L2capChannelParams::basic(bt_classic_core::DEFAULT_MTU),
        interrupt_params: L2capChannelParams::basic(bt_classic_core::DEFAULT_MTU),
        protocol: Protocol::Report,
        idle: 0,
        report_ids: false,
        supports_boot_protocol: true,
        response_timeout: bt_classic_core::Duration::from_secs(20),
    };

    /// Returns the PSM policy for the control channel.
    pub const fn control_psm_policy(&self) -> PsmPolicy {
        psm_policy(self.control_params, self.security)
    }

    /// Returns the PSM policy for the interrupt channel.
    pub const fn interrupt_psm_policy(&self) -> PsmPolicy {
        psm_policy(self.interrupt_params, self.security)
    }
}

impl Default for HidDeviceConfig {
    fn default() -> Self {
        Self::DEFAULT
    }
}

const fn psm_policy(
    params: L2capChannelParams,
    security: Option<SecurityRequirements>,
) -> PsmPolicy {
    let mut policy = PsmPolicy::from_channel_params(params);
    if let Some(security) = security {
        policy.security = security;
    }
    policy
}

/// The control PSM, re-exported for policy registration.
pub const CONTROL_CHANNEL_PSM: u16 = CONTROL_PSM;
/// The interrupt PSM, re-exported for policy registration.
pub const INTERRUPT_CHANNEL_PSM: u16 = INTERRUPT_PSM;

/// The service UUID a host searches for.
pub const HID_SERVICE_UUID: Uuid = crate::sdp::HUMAN_INTERFACE_DEVICE;
