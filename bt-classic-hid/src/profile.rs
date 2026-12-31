//! Public HID profile configuration, actions, events, and inputs.

use bt_classic_core::{ChannelId, L2capChannelParams, PsmPolicy, SecurityRequirements};
use bt_core::{ConnHandle, Status, Uuid};

use crate::error::Error;
use crate::hidp::{HandshakeStatus, Protocol, ReportType};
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
    pub connect_timeout: bt_core::Duration,
    /// Time to wait for a HIDP response.
    pub response_timeout: bt_core::Duration,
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
            level: bt_classic_core::SecurityLevel::Level0,
        }),
        control_params: L2capChannelParams::basic(bt_classic_core::DEFAULT_MTU),
        interrupt_params: L2capChannelParams::basic(bt_classic_core::DEFAULT_MTU),
        sdp_max_bytes: 512,
        connect_timeout: bt_core::Duration::from_secs(20),
        response_timeout: bt_core::Duration::from_secs(20),
        protocol: None,
        report_ids: None,
    };

    /// Returns the PSM policy for the control channel.
    #[must_use]
    pub const fn control_psm_policy(&self) -> PsmPolicy {
        psm_policy(self.control_params, self.security)
    }

    /// Returns the PSM policy for the interrupt channel.
    #[must_use]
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
    /// The protocol mode at the start of each HID connection.
    pub protocol: Protocol,
    /// The idle rate at the start of each HID connection, in 4 ms units; zero
    /// means infinite.
    pub idle: u8,
    /// Whether the report descriptor declares report IDs.
    pub report_ids: bool,
    /// Whether the device accepts SET_PROTOCOL with the boot protocol.
    pub supports_boot_protocol: bool,
    /// Time to wait for the application to answer a GET_REPORT.
    pub response_timeout: bt_core::Duration,
}

impl HidDeviceConfig {
    /// The default configuration.
    pub const DEFAULT: Self = Self {
        security: Some(SecurityRequirements {
            authentication: true,
            encryption: true,
            mitm_protection: false,
            authorization: false,
            level: bt_classic_core::SecurityLevel::Level0,
        }),
        control_params: L2capChannelParams::basic(bt_classic_core::DEFAULT_MTU),
        interrupt_params: L2capChannelParams::basic(bt_classic_core::DEFAULT_MTU),
        protocol: Protocol::Report,
        idle: 0,
        report_ids: false,
        supports_boot_protocol: true,
        response_timeout: bt_core::Duration::from_secs(20),
    };

    /// Returns the PSM policy for the control channel.
    #[must_use]
    pub const fn control_psm_policy(&self) -> PsmPolicy {
        psm_policy(self.control_params, self.security)
    }

    /// Returns the PSM policy for the interrupt channel.
    #[must_use]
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
