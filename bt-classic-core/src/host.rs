//! The sans-IO host core: ingress, egress, command scheduling, and bounded
//! queues.
//!
//! This module owns the [`Host`] type, its configuration and capacities, the
//! constructor, and the state accessors. The rest of the implementation lives
//! under `host/`, split by concern, and each submodule starts with
//! `use super::*;`. Keeping the shared imports here gives those submodules one
//! dependency list instead of repeating the same long block.

use bt_core::collections::{Deque, String, Vec};

use crate::hci::ScanEnable;
use crate::{event::Event, event::RoutedEvent};
use crate::{
    gap::AssociationModel, gap::ConnectionInfo, gap::DeviceInfo, gap::InquiryParams,
    gap::PairingAuthorization, gap::RemoteVersion, gap::SecurityConfig, gap::SecurityLevel,
    gap::SecurityRequirements, gap::SecurityState, gap::association_model,
    gap::link_key_meets_level, gap::link_key_type_is_authenticated, gap::state::Connection,
    gap::state::DEFAULT_MAX_DEVICES, gap::state::GapState, gap::state::IncomingState,
    gap::state::InquiryState, gap::state::LinkInfoStage, gap::state::MAX_FEATURE_PAGE,
    gap::state::NameOrigin, gap::state::PendingConnect, gap::state::PendingIncoming,
    gap::state::PendingPairing, gap::state::PendingRemoteName, gap::state::PendingSecurityRequest,
    gap::state::SecurityProcedure, gap::state::SecurityRequestKind,
};
use crate::{
    hci::Command, hci::EncryptionEnabled, hci::FlowControlEnable, hci::InquiryMode,
    hci::ScanActivity, hci::ScanType, hci::ScoPcmIntParams, hci::event, hci::event::HciEvent,
    hci::event::InquiryResult,
};
use crate::{
    l2cap::ChannelDirection, l2cap::ChannelId, l2cap::ChannelInfo, l2cap::ConnectionResult,
    l2cap::DEFAULT_MTU, l2cap::Effects as L2capEffects, l2cap::L2capChannelParams,
    l2cap::L2capEvent, l2cap::L2capState, l2cap::OwnerId, l2cap::PsmPolicy,
    l2cap::ReliabilityCounters,
};
use crate::{
    sco::ESCO_LINK_TYPE, sco::PendingScoChange, sco::PendingScoIncoming, sco::PendingScoSetup,
    sco::SCO_LINK_TYPE, sco::ScoChangeKind, sco::ScoInfo, sco::ScoLink, sco::ScoLinkType,
    sco::ScoParams, sco::ScoState, sco::ScoTx, sco::VoiceSetting,
};
use crate::{
    sdp::AttributeList, sdp::AttributeRange, sdp::ClientEvent, sdp::SDP_EFFECTS, sdp::SDP_PSM,
    sdp::SdpConfig, sdp::SdpError, sdp::SdpState,
};
use bt_core::Uuid;
use bt_core::addr::{
    BdAddr, ClassOfDevice, ConnHandle, IoCapabilities, LinkKey, LinkKeyType, OobDataPresent,
    Passkey, PinCode, Role,
};
use bt_core::error::Error;
use bt_core::time::{Duration, Instant};
use bt_core::{AuthenticationRequirements, Eir, EirAdvertisement, MAX_EIR_LEN, NameKind};
use bt_core::{
    hci::DisconnectReason, hci::HostRejectReason, hci::IoCapabilityNegativeReplyReason,
    hci::PbFlag, hci::Status, hci::codes::EVENT_MASK_DEFAULT,
    hci::codes::EVENT_MASK_PAGE_2_DEFAULT, hci::codes::manufacturer,
};

mod acl;
mod command;
mod events;
mod gap;
mod gap_events;
mod ingress;
mod init;
mod l2cap;
mod sco;
mod sdp;
mod security;

#[cfg(feature = "raw-acl")]
use acl::AclTxState;
use command::{CommandContext, InFlight, PendingConfig, QueuedCommand, SecurityReply};
use events::EventMeta;
use init::InitState;

/// The maximum number of queued HCI commands.
const MAX_PENDING_COMMANDS: usize = 8;

/// Maximum number of unknown handles whose inbound ACL buffers are tracked
/// individually while awaiting a `Host Number Of Completed Packets` command.
///
/// Any further distinct unknown handles are folded into a single aggregated
/// completion so controller buffer credits are never dropped. See
/// [`HciState::unknown_host_completion_overflow`].
const MAX_UNKNOWN_COMPLETION_HANDLES: usize = 32;

/// The maximum number of queued outbound ACL messages.
#[cfg(feature = "raw-acl")]
const MAX_PENDING_ACL: usize = 2;

/// The default bandwidth used for basic SCO/eSCO setup commands, in bytes per
/// second.
const DEFAULT_SCO_BANDWIDTH: u32 = 8_000;

/// The HCI link type value for an ACL link.
const ACL_LINK_TYPE: u8 = 0x01;

/// Number of local LMP feature pages cached during initialization.
///
/// Page 0 is read by `Read Local Supported Features`, and page 2 (which carries
/// Secure Connections Controller Support at bit 136) by `Read Local Extended
/// Features`.
const LOCAL_FEATURE_PAGES: usize = 3;

/// Host configuration.
#[derive(Clone, Debug)]
pub struct HostConfig {
    /// Local device name written during initialization.
    pub local_name: String<248>,
    /// Local Class of Device.
    pub class_of_device: ClassOfDevice,
    /// Local Extended Inquiry Response written during initialization.
    ///
    /// When `None`, the controller keeps its default (empty) EIR. SDP discovery
    /// remains the authoritative service-discovery path either way.
    ///
    /// The device-name record is host-managed: any complete (`0x09`) or
    /// shortened (`0x08`) record in this advertisement is replaced by one built
    /// from [`Self::local_name`] when the EIR is written, as Vol 3 Part C §8
    /// requires. Set the name through [`Self::local_name`] (or
    /// [`Host::set_local_name`]), not through the advertisement.
    pub eir: Option<EirAdvertisement>,
    /// Inquiry result reporting mode written during initialization.
    ///
    /// A controller left in its default standard mode reports devices with the
    /// plain `Inquiry Result` event, which carries neither RSSI nor EIR data, so
    /// [`crate::gap::DeviceInfo::rssi`], [`crate::gap::DeviceInfo::name`], and
    /// [`crate::gap::DeviceInfo::eir`] stay empty during discovery. The default
    /// requests `Inquiry Result with RSSI` and `Extended Inquiry Result` so
    /// those fields populate. When `None`, the controller keeps its default
    /// mode. The stage is optional: a controller that rejects the command still
    /// reaches `Ready`.
    pub inquiry_mode: Option<InquiryMode>,
    /// Inquiry/page scan enable setting.
    pub scan_enable: ScanEnable,
    /// Inquiry scan interval and window written during initialization.
    ///
    /// When `None`, the controller keeps its own defaults. GAP lets the Host
    /// choose the scan interval and window to trade discovery speed against
    /// power consumption (Vol 3 Part C §4.1); set this together with
    /// [`inquiry_scan_type`](Self::inquiry_scan_type) to meet the T_GAP(101),
    /// T_GAP(102), and T_GAP(105) recommendations.
    pub inquiry_scan_activity: Option<ScanActivity>,
    /// Page scan interval and window written during initialization.
    ///
    /// When `None`, the controller keeps its own defaults. GAP lets the Host
    /// choose the scan interval and window to trade connection speed against
    /// power consumption and bandwidth (Vol 3 Part C §4.2).
    pub page_scan_activity: Option<ScanActivity>,
    /// Inquiry scan type written during initialization.
    ///
    /// When `None`, the controller keeps its default standard scan. GAP
    /// recommends interlaced scan when discovery speed matters or when a SCO/
    /// eSCO link is active (Vol 3 Part C §4.1).
    pub inquiry_scan_type: Option<ScanType>,
    /// Page scan type written during initialization.
    ///
    /// When `None`, the controller keeps its default standard scan. GAP
    /// recommends interlaced scan for the fast and medium connectability
    /// scenarios (Vol 3 Part C §4.2). Interlaced scan is optional in the
    /// controller; a rejection leaves the previous value in place.
    pub page_scan_type: Option<ScanType>,
    /// Page timeout in baseband slots (0.625 ms units).
    ///
    /// Clamped to the legal range `0x0001..=0xFFFF` (Vol 4 Part E §7.3.16); a
    /// zero value is corrected to one during initialization.
    pub page_timeout: u16,
    /// Connection accept timeout in baseband slots (0.625 ms units).
    ///
    /// Clamped to the legal range `0x0001..=0xB540` (Vol 4 Part E §7.3.14)
    /// during initialization.
    pub connection_accept_timeout: u16,
    /// Link supervision timeout applied to each new ACL link, in 0.625 ms
    /// units.
    ///
    /// When `None`, the controller's own value is left in place. Setting a
    /// timeout lets the controller detect and tear down a link whose peer has
    /// disappeared without reporting `Disconnection Complete`; without one,
    /// some controllers keep the dead link and reject a new `Create
    /// Connection` for the same address.
    ///
    /// `0` means no timeout (the link is never torn down by supervision).
    /// Every other `u16` is the full legal HCI range `0x0001..=0xFFFF` (Vol 4
    /// Part E §7.3.42); the controller itself answers `Parameter Out Of
    /// Mandatory Range` when the value is below the controller's mandatory
    /// `0x0190` floor, and that rejection is reported through
    /// `Event::ConfigChanged`. Vol 4 Part E §7.3.42 only lets the Central write
    /// the link supervision timeout, so the host skips this write on links
    /// where it is the Peripheral.
    pub link_supervision_timeout: Option<u16>,
    /// Security policy used during initialization and by the optional
    /// automatic link-security policy.
    ///
    /// [`SecurityConfig::auto_security`] can start authentication and encryption
    /// on each new ACL link; it defaults to [`SecurityRequirements::NONE`], which
    /// keeps security application-driven.
    pub security: SecurityConfig,
    /// Allow the peer to request a role switch during connection setup.
    ///
    /// Defaults to `true`, matching BTstack, so a peer that needs to own the
    /// piconet can switch roles while the link is established. The resulting
    /// change is reported through [`crate::Event::RoleChanged`]. Set to `false`
    /// to reject such requests and keep the local role requested at setup.
    pub allow_role_switch: bool,
    /// Automatically accept incoming ACL connection requests.
    ///
    /// When disabled, the stack emits [`crate::Event::ConnectionRequest`] and
    /// waits for `accept_connection` or `reject_connection`.
    pub auto_accept_connections: bool,
    /// Local role requested when [`Self::auto_accept_connections`] answers an
    /// incoming ACL connection request.
    ///
    /// The role is a request, not a guarantee: the peer may still ask for a
    /// role switch once the link is up. The default follows the peer's
    /// topology, which is what this stack has always sent. BlueZ asks for
    /// [`Role::Central`] instead, so a host that owns the piconet (an Audio
    /// Gateway, for example) can match it. This does not affect
    /// [`Host::accept_connection`], which takes the role from its caller.
    pub accept_role: Role,
    /// Maximum time to wait for a connection procedure (outbound connect or
    /// an accepted incoming connection) to complete.
    pub connect_timeout: Duration,
    /// Maximum time to wait for the `Disconnection Complete` event after the
    /// controller accepts a `Disconnect` command.
    ///
    /// `Disconnect` uses the two-event model: `Command Status` confirms that the
    /// controller accepted the command, then a separate completion event reports
    /// the teardown (Vol 4 Part E §4.4). The command deadline only covers the
    /// status, so without a bound here a lost completion event would leave the
    /// link marked as disconnecting forever. On expiry the host releases its
    /// local state and reports [`Event::Disconnected`] or
    /// [`Event::ScoDisconnected`] with [`Status::HOST_TIMEOUT`].
    pub disconnect_timeout: Duration,
    /// Configure controller-to-host flow control during initialization.
    ///
    /// The stack advertises the [`Self::host_acl_packets`] buffers and, when
    /// [`Self::sco_over_hci`] is set and the controller supports SCO/eSCO over
    /// HCI, the total synchronous RX capacity of the link table (one inbound
    /// packet slot per synchronous link), then returns them to the controller
    /// with `Host Number Of Completed Packets` as inbound data is consumed.
    ///
    /// `Host Buffer Size` is sent even when this is `false`: the host buffers
    /// are bounded by the `ACL_MTU`/`SCO_MTU` const generics regardless, and
    /// Vol 4 Part E §7.3.39 only lets the controller assume unlimited host
    /// buffers when the command was never issued. Without flow control the
    /// advertised packet counts are effectively unlimited because the host
    /// cannot return completions. Enabling this requires the controller to
    /// advertise and accept `Host Buffer Size`; a controller that does not
    /// advertise the command skips flow-control setup, and a rejection after
    /// `Set Controller To Host Flow Control` fails initialization until
    /// [`Host::retry_init`] resets the controller (Vol 4 Part E §7.3.38–40).
    pub controller_to_host_flow_control: bool,
    /// Route synchronous (SCO/eSCO) audio over the HCI transport.
    ///
    /// Controllers in the Broadcom/Cypress/Infineon family default their
    /// synchronous audio to the PCM/I2S interface. A host that carries SCO
    /// over HCI — the only route this stack supports — has to switch the route
    /// with the vendor `Write_SCO_PCM_Int_Param` command during
    /// initialization. Without it, such a controller can accept a synchronous
    /// setup command but never report the resulting link when the PCM
    /// interface is not wired, which is the case on the Pico W's CYW43439.
    ///
    /// The routing command is only sent when the controller reports a
    /// matching manufacturer, so other controllers are unaffected.
    ///
    /// Setting this also enables host-to-controller synchronous flow control
    /// with `Write Synchronous Flow Control Enable`, so the controller reports
    /// completions for the SCO/eSCO packets the host sends and replenishes the
    /// `Read Buffer Size` synchronous buffer count. That direction is
    /// independent of [`Self::controller_to_host_flow_control`]; without the
    /// command the host stops sending once the initial synchronous count is
    /// used up (Vol 4 Part E §4.1.1, §7.3.37). When
    /// [`Self::controller_to_host_flow_control`] is also set, the
    /// initialization sequence additionally advertises one synchronous RX
    /// buffer per link; a controller that rejects the combined flow-control
    /// value falls back to ACL-only controller-to-host flow control.
    ///
    /// Vol 4 Part E §7.4.5 lets a controller report
    /// `Total_Num_Synchronous_Data_Packets == 0x0000`, meaning it does not
    /// support SCO or eSCO over HCI. In that case the stack reports
    /// [`Host::controller_supports_sco_over_hci`] as `false`, skips the
    /// synchronous flow-control and routing stages, refuses synchronous setup
    /// and accept, and never emits HCI Synchronous Data packets.
    pub sco_over_hci: bool,
    /// Host ACL buffer size advertised when controller-to-host flow control is
    /// configured.
    ///
    /// Clamped to the `ACL_MTU` const generic, the controller's `Read Buffer
    /// Size` length, and at least one octet (Vol 4 Part E §7.3.39). A zero
    /// value means "use `ACL_MTU`". Size the transport for
    /// [`Host::MAX_CONTROLLER_PACKET`] to receive the advertised maximum.
    pub host_acl_mtu: u16,
    /// Host ACL packet count advertised when controller-to-host flow control is
    /// configured.
    ///
    /// Vol 4 Part E §7.3.39 sets the range to `1..=0xFFFF`; a zero value is
    /// repaired to one. Without controller-to-host flow control the stack
    /// advertises `0xFFFF` instead, because it does not return completions.
    pub host_acl_packets: u16,
    /// Host synchronous data packet length advertised when controller-to-host
    /// flow control is configured and SCO is routed over HCI.
    ///
    /// Clamped to the `SCO_MTU` const generic and the controller's `Read
    /// Buffer Size` length, and at least one octet. A zero value means "use
    /// `SCO_MTU`".
    pub host_sco_mtu: u8,
    /// Keep SCO/eSCO audio flowing on a controller that accepts `Write
    /// Synchronous Flow Control Enable` but never reports completions for
    /// synchronous handles.
    ///
    /// When `false` (the default, and the conformant behaviour), the
    /// `Total_Num_Synchronous_Data_Packets` reported by `Read Buffer Size` is a
    /// hard host-to-controller credit limit from the first packet (Vol 4 Part E
    /// §4.1.1): the host does not submit a synchronous packet once the free
    /// buffer count reaches zero. A controller that accepts synchronous flow
    /// control but never sends `Number Of Completed Packets` for synchronous
    /// handles would then silence the link after that many packets.
    ///
    /// Enabling this quirk lets the host exceed the advertised count on such a
    /// controller until the first completion proves that it accounts for the
    /// link. That can overrun the controller's synchronous buffers, so only
    /// enable it for a specific controller known to have this defect. Once a
    /// completion arrives, the normal credit limit applies again.
    pub sco_missing_completion_quirk: bool,
    /// Voice setting written during initialization.
    ///
    /// When `None`, the controller keeps its default voice setting.
    pub voice_setting: Option<VoiceSetting>,
    /// Accept incoming SCO/eSCO connection requests.
    ///
    /// When disabled, incoming synchronous connection requests are rejected.
    /// This can also be changed at runtime with
    /// [`Host::set_sco_acceptance`].
    pub accept_incoming_sco: bool,
    /// Maximum time to wait for a command completion or status event.
    pub command_timeout: Duration,
    /// Signaling retransmission timeout for the first transmission of an L2CAP
    /// connection or configuration request.
    ///
    /// Clamped to 1–60 s, the RTX range in Vol 3 Part A §6.2.1.
    pub l2cap_rtx: Duration,
    /// Extended response timeout for an L2CAP connection request that the peer
    /// answered with `Pending`.
    ///
    /// Clamped to 60–300 s, the ERTX range in Vol 3 Part A §6.2.2. A pending
    /// channel is terminated at most 300 s after the `Pending` response.
    pub l2cap_ertx: Duration,
    /// Maximum time to wait for an authentication or encryption to complete after
    /// the controller accepted the command.
    pub security_timeout: Duration,
    /// Service Discovery Protocol configuration.
    pub sdp: SdpConfig,
}

impl Default for HostConfig {
    fn default() -> Self {
        let mut local_name = String::new();
        // The string is shorter than the fixed capacity.
        let _ = local_name.push_str("bt-classic-core");
        Self {
            local_name,
            class_of_device: ClassOfDevice::UNSPECIFIED,
            eir: None,
            inquiry_mode: Some(InquiryMode::RssiAndExtended),
            scan_enable: ScanEnable::None,
            inquiry_scan_activity: None,
            page_scan_activity: None,
            inquiry_scan_type: None,
            page_scan_type: None,
            page_timeout: 0x2000,
            connection_accept_timeout: 0x1fa0,
            link_supervision_timeout: None,
            security: SecurityConfig::default(),
            allow_role_switch: true,
            auto_accept_connections: false,
            accept_role: Role::Peripheral,
            connect_timeout: Duration::from_secs(10),
            disconnect_timeout: Duration::from_secs(10),
            controller_to_host_flow_control: false,
            sco_over_hci: false,
            host_acl_mtu: 1024,
            host_acl_packets: 8,
            host_sco_mtu: 64,
            sco_missing_completion_quirk: false,
            voice_setting: None,
            accept_incoming_sco: false,
            command_timeout: Duration::from_secs(1),
            l2cap_rtx: Duration::from_secs(30),
            l2cap_ertx: Duration::from_secs(300),
            security_timeout: Duration::from_secs(30),
            sdp: SdpConfig::default(),
        }
    }
}

/// A runtime configuration command whose outcome is reported by
/// [`Event::ConfigChanged`].
///
/// Each variant names the value a setter queued. The setter returns `Ok` once
/// the command is queued; the cached configuration changes, and the event is
/// emitted, only when the controller answers. A non-success status (including
/// [`Status::HOST_TIMEOUT`]) leaves the previous value in place.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ConfigKind {
    /// `Write Local Name`.
    LocalName,
    /// `Write Class Of Device`.
    ClassOfDevice,
    /// `Write Extended Inquiry Response`.
    ExtendedInquiryResponse,
    /// `Write Scan Enable`.
    ScanEnable,
    /// `Write Inquiry Scan Activity`.
    InquiryScanActivity,
    /// `Write Page Scan Activity`.
    PageScanActivity,
    /// `Write Inquiry Scan Type`.
    InquiryScanType,
    /// `Write Page Scan Type`.
    PageScanType,
    /// `Write Page Timeout`.
    PageTimeout,
    /// `Write Connection Accept Timeout`.
    ConnectionAcceptTimeout,
    /// `Write Link Supervision Timeout`.
    LinkSupervisionTimeout,
    /// `Write Voice Setting`.
    VoiceSetting,
}

/// A stage of the HCI initialization sequence.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum InitStage {
    /// `Reset`
    Reset,
    /// `Read Local Version Information`
    ReadLocalVersionInformation,
    /// `Read BD_ADDR`
    ReadBdAddr,
    /// `Read Buffer Size`
    ReadBufferSize,
    /// `Read Local Supported Features`
    ReadLocalSupportedFeatures,
    /// `Read Local Supported Commands`
    ReadLocalSupportedCommands,
    /// `Read Local Extended Features`
    ReadLocalExtendedFeatures,
    /// `Set Event Mask`
    SetEventMask,
    /// `Set Event Mask Page 2`
    SetEventMaskPage2,
    /// `Write Simple Pairing Mode`
    WriteSimplePairingMode,
    /// `Write Secure Connections Host Support`
    WriteSecureConnectionsHostSupport,
    /// `Write Local Name`
    WriteLocalName,
    /// `Write Class of Device`
    WriteClassOfDevice,
    /// `Write Extended Inquiry Response`
    WriteExtendedInquiryResponse,
    /// `Write Inquiry Mode`
    WriteInquiryMode,
    /// `Write Scan Enable`
    WriteScanEnable,
    /// `Write Inquiry Scan Activity`
    WriteInquiryScanActivity,
    /// `Write Page Scan Activity`
    WritePageScanActivity,
    /// `Write Inquiry Scan Type`
    WriteInquiryScanType,
    /// `Write Page Scan Type`
    WritePageScanType,
    /// `Write Page Timeout`
    WritePageTimeout,
    /// `Write Connection Accept Timeout`
    WriteConnectionAcceptTimeout,
    /// `Write Authentication Enable`
    WriteAuthenticationEnable,
    /// `Set Controller To Host Flow Control`
    SetControllerToHostFlowControl,
    /// `Host Buffer Size`
    HostBufferSize,
    /// `Write Synchronous Flow Control Enable`
    WriteSynchronousFlowControlEnable,
    /// Broadcom/Cypress/Infineon `Write_SCO_PCM_Int_Param`
    WriteScoRouting,
    /// `Write Voice Setting`
    WriteVoiceSetting,
    /// Initialization is complete.
    Ready,
}

impl InitStage {
    /// Returns the next stage.
    ///
    /// Secure Simple Pairing and Secure Connections host support are enabled
    /// right after the event masks, before the controller is given a name,
    /// class of device, or page scan setting. Some controllers answer a later
    /// `Write Simple Pairing Mode` with `Command Disallowed`, which silently
    /// forces legacy pairing for the rest of the session, so the modes are
    /// enabled as early as possible. Both stages are optional: a controller
    /// that rejects them still reaches `Ready`, it just keeps its previous
    /// pairing mode.
    const fn next(self) -> Self {
        match self {
            Self::Reset => Self::ReadLocalVersionInformation,
            Self::ReadLocalVersionInformation => Self::ReadBdAddr,
            Self::ReadBdAddr => Self::ReadBufferSize,
            Self::ReadBufferSize => Self::ReadLocalSupportedFeatures,
            Self::ReadLocalSupportedFeatures => Self::ReadLocalSupportedCommands,
            Self::ReadLocalSupportedCommands => Self::ReadLocalExtendedFeatures,
            Self::ReadLocalExtendedFeatures => Self::SetEventMask,
            Self::SetEventMask => Self::SetEventMaskPage2,
            Self::SetEventMaskPage2 => Self::WriteSimplePairingMode,
            Self::WriteSimplePairingMode => Self::WriteSecureConnectionsHostSupport,
            Self::WriteSecureConnectionsHostSupport => Self::WriteLocalName,
            Self::WriteLocalName => Self::WriteClassOfDevice,
            Self::WriteClassOfDevice => Self::WriteExtendedInquiryResponse,
            Self::WriteExtendedInquiryResponse => Self::WriteInquiryMode,
            Self::WriteInquiryMode => Self::WriteInquiryScanActivity,
            Self::WriteInquiryScanActivity => Self::WriteInquiryScanType,
            Self::WriteInquiryScanType => Self::WritePageScanActivity,
            Self::WritePageScanActivity => Self::WritePageScanType,
            Self::WritePageScanType => Self::WritePageTimeout,
            Self::WritePageTimeout => Self::WriteConnectionAcceptTimeout,
            Self::WriteConnectionAcceptTimeout => Self::WriteAuthenticationEnable,
            Self::WriteAuthenticationEnable => Self::SetControllerToHostFlowControl,
            Self::SetControllerToHostFlowControl => Self::HostBufferSize,
            Self::HostBufferSize => Self::WriteSynchronousFlowControlEnable,
            Self::WriteSynchronousFlowControlEnable => Self::WriteScoRouting,
            Self::WriteScoRouting => Self::WriteVoiceSetting,
            Self::WriteVoiceSetting => Self::WriteScanEnable,
            // Scan enable is last: the device must not become discoverable or
            // connectable until every timeout, authentication, and flow-control
            // stage has completed (Vol 4 Part E §7.3.18, §7.3.38).
            Self::WriteScanEnable | Self::Ready => Self::Ready,
        }
    }

    const fn is_optional(self) -> bool {
        matches!(
            self,
            Self::ReadLocalSupportedCommands
                | Self::ReadLocalExtendedFeatures
                | Self::SetEventMaskPage2
                | Self::WriteSimplePairingMode
                | Self::WriteSecureConnectionsHostSupport
                | Self::WriteAuthenticationEnable
                | Self::SetControllerToHostFlowControl
                | Self::HostBufferSize
                | Self::WriteSynchronousFlowControlEnable
                | Self::WriteScoRouting
                | Self::WriteExtendedInquiryResponse
                | Self::WriteInquiryMode
                | Self::WriteInquiryScanActivity
                | Self::WritePageScanActivity
                | Self::WriteInquiryScanType
                | Self::WritePageScanType
                | Self::WriteVoiceSetting
        )
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Reset => "reset",
            Self::ReadLocalVersionInformation => "read-local-version",
            Self::ReadBdAddr => "read-bd-addr",
            Self::ReadBufferSize => "read-buffer-size",
            Self::ReadLocalSupportedFeatures => "read-local-features",
            Self::ReadLocalSupportedCommands => "read-local-supported-commands",
            Self::ReadLocalExtendedFeatures => "read-local-extended-features",
            Self::SetEventMask => "set-event-mask",
            Self::SetEventMaskPage2 => "set-event-mask-page-2",
            Self::WriteSimplePairingMode => "write-simple-pairing-mode",
            Self::WriteSecureConnectionsHostSupport => "write-secure-connections",
            Self::WriteLocalName => "write-local-name",
            Self::WriteClassOfDevice => "write-class-of-device",
            Self::WriteExtendedInquiryResponse => "write-eir",
            Self::WriteInquiryMode => "write-inquiry-mode",
            Self::WriteInquiryScanActivity => "write-inquiry-scan-activity",
            Self::WritePageScanActivity => "write-page-scan-activity",
            Self::WriteInquiryScanType => "write-inquiry-scan-type",
            Self::WritePageScanType => "write-page-scan-type",
            Self::WriteScanEnable => "write-scan-enable",
            Self::WritePageTimeout => "write-page-timeout",
            Self::WriteConnectionAcceptTimeout => "write-accept-timeout",
            Self::WriteAuthenticationEnable => "write-authentication-enable",
            Self::SetControllerToHostFlowControl => "flow-control",
            Self::HostBufferSize => "host-buffer-size",
            Self::WriteSynchronousFlowControlEnable => "write-sync-flow-control",
            Self::WriteScoRouting => "write-sco-routing",
            Self::WriteVoiceSetting => "write-voice-setting",
            Self::Ready => "ready",
        }
    }
}

/// Local HCI/LMP version information.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct LocalVersion {
    /// HCI version.
    pub hci_version: u8,
    /// HCI revision.
    pub hci_revision: u16,
    /// LMP version.
    pub lmp_version: u8,
    /// Manufacturer identifier.
    pub manufacturer: u16,
    /// LMP subversion.
    pub lmp_subversion: u16,
}

/// An outbound ACL fragment.
#[derive(Debug)]
pub struct AclTx<'a> {
    /// Connection handle.
    pub handle: ConnHandle,
    /// Packet-boundary flag.
    ///
    /// Always a wire-valid value: [`PbFlag::FirstNonFlushable`],
    /// [`PbFlag::FirstFlushable`], or [`PbFlag::Continuing`]. The host-side
    /// [`PbFlag::Complete`] convenience is resolved to
    /// [`PbFlag::FirstNonFlushable`], and [`PbFlag::Reserved`] is never emitted
    /// (Vol 4 Part E §5.4.2 marks `0b11` reserved).
    pub pb: PbFlag,
    /// Payload bytes.
    pub data: &'a [u8],
}

/// Minimum legal `Page_Timeout` value (Vol 4 Part E §7.3.16).
pub(super) const PAGE_TIMEOUT_MIN: u16 = 0x0001;
/// Minimum legal `Connection_Accept_Timeout` value (Vol 4 Part E §7.3.14).
pub(super) const CONNECTION_ACCEPT_TIMEOUT_MIN: u16 = 0x0001;
/// Maximum legal `Connection_Accept_Timeout` value (Vol 4 Part E §7.3.14).
pub(super) const CONNECTION_ACCEPT_TIMEOUT_MAX: u16 = 0xb540;

/// The sans-IO Bluetooth Classic host core.
///
/// The type parameters bound all dynamic state:
///
/// - `MAX_CONNECTIONS`: ACL connection table capacity.
/// - `MAX_L2CAP_CHANNELS`: L2CAP channel capacity.
/// - `ACL_MTU`: maximum HCI ACL payload buffered by the host.
/// - `L2CAP_MTU`: maximum L2CAP SDU size buffered per channel.
/// - `MAX_EVENTS`: application event queue capacity.
/// - `SCO_MTU`: maximum HCI synchronous payload buffered per link.
#[allow(clippy::type_complexity)]
pub struct Host<
    const MAX_CONNECTIONS: usize = 4,
    const MAX_L2CAP_CHANNELS: usize = 8,
    const ACL_MTU: usize = 1024,
    const L2CAP_MTU: usize = 672,
    const MAX_EVENTS: usize = 16,
    const SCO_MTU: usize = 64,
    const MAX_DEVICES: usize = DEFAULT_MAX_DEVICES,
> {
    config: HostConfig,
    now: Instant,
    hci: HciState,
    init: InitState,
    gap: GapState<MAX_CONNECTIONS, MAX_DEVICES>,
    l2cap: L2capState<MAX_CONNECTIONS, MAX_L2CAP_CHANNELS, L2CAP_MTU>,
    sdp: SdpState<MAX_CONNECTIONS, MAX_L2CAP_CHANNELS, L2CAP_MTU>,
    sco: ScoState<MAX_CONNECTIONS, SCO_MTU>,
    sco_delivered: Option<ConnHandle>,
    events: Deque<EventMeta, MAX_EVENTS>,
    pending_payload: Option<EventMeta>,
    events_dropped: u32,
    state_events_dropped: u32,
    /// Authentication requirements override applied to the next IO capability
    /// reply for the stored address.
    ///
    /// Set by [`Host::request_mitm_protection`] after a stored link key was
    /// rejected as too weak (Vol 4 Part E §7.7.23) and consumed by the next
    /// `IO Capability Request Reply`, automatic or explicit.
    pairing_authentication_requirements: Option<(BdAddr, AuthenticationRequirements)>,
    commands: Deque<QueuedCommand, MAX_PENDING_COMMANDS>,
    in_flight: Option<InFlight>,
    #[cfg(feature = "raw-acl")]
    acl_tx: AclTxState<ACL_MTU>,
}

/// The default stack capacities.
///
/// The bounded build uses inline storage, so the connection, channel, and event
/// tables are paid for in the object's size. The `alloc` build backs them with
/// heap collections and therefore defaults to larger tables: the memory is only
/// charged as the tables fill. The ACL, L2CAP, and SCO payload bounds stay the
/// same in both builds so the HCI and adapter buffer contracts do not move.
///
/// Use the `*_CAPACITY` associated constants on [`Host`] when a test or an
/// application needs the effective bound instead of duplicating the numbers.
#[cfg(not(feature = "alloc"))]
pub type DefaultHost = Host<4, 8, 1024, 672, 16, 64>;

/// The default stack capacities for the heap-backed build.
///
/// The table capacities are much larger because their storage grows on demand
/// on the heap: the `Host` object is the same size for every `N`, and memory
/// is only charged for slots that are actually live. The payload bounds match
/// the bounded build so the HCI and adapter buffer contracts do not move.
#[cfg(feature = "alloc")]
pub type DefaultHost = Host<16, 64, 1024, 672, 128, 64>;

/// The heap-backed stack capacities, named explicitly.
///
/// This is the same layout as the `alloc` build's [`DefaultHost`]. It exists
/// as a separate name for code that wants the heap-backed capacities without
/// depending on which feature set is active.
#[cfg(feature = "alloc")]
pub type HeapHost = Host<16, 64, 1024, 672, 128, 64>;

/// Names a [`Host`] with labeled buffer capacities.
///
/// [`Host`] takes its capacities as positional const generics, and two of them
/// are MTU sizes, so a plain `Host<...>` is easy to mis-order. This macro takes
/// the same values by name and expands to the type:
///
/// ```
/// type SmallStack = bt_classic_core::host! {
///     connections: 2,
///     channels: 4,
///     acl_mtu: 512,
///     l2cap_mtu: 512,
///     events: 8,
///     sco_mtu: 32,
/// };
/// ```
///
/// `devices` is optional and selects the discovery cache capacity (default 16,
/// at most 32):
///
/// ```
/// type SourceStack = bt_classic_core::host! {
///     connections: 1,
///     channels: 4,
///     acl_mtu: 704,
///     l2cap_mtu: 672,
///     events: 8,
///     sco_mtu: 64,
///     devices: 4,
/// };
/// ```
#[macro_export]
macro_rules! host {
    (
        connections: $connections:literal,
        channels: $channels:literal,
        acl_mtu: $acl_mtu:literal,
        l2cap_mtu: $l2cap_mtu:literal,
        events: $events:literal,
        sco_mtu: $sco_mtu:literal,
        devices: $devices:literal $(,)?
    ) => {
        $crate::Host<
            $connections,
            $channels,
            $acl_mtu,
            $l2cap_mtu,
            $events,
            $sco_mtu,
            $devices,
        >
    };
    (
        connections: $connections:literal,
        channels: $channels:literal,
        acl_mtu: $acl_mtu:literal,
        l2cap_mtu: $l2cap_mtu:literal,
        events: $events:literal,
        sco_mtu: $sco_mtu:literal $(,)?
    ) => {
        $crate::Host<$connections, $channels, $acl_mtu, $l2cap_mtu, $events, $sco_mtu>
    };
}

impl<
    const MAX_CONNECTIONS: usize,
    const MAX_L2CAP_CHANNELS: usize,
    const ACL_MTU: usize,
    const L2CAP_MTU: usize,
    const MAX_EVENTS: usize,
    const SCO_MTU: usize,
    const MAX_DEVICES: usize,
> Host<MAX_CONNECTIONS, MAX_L2CAP_CHANNELS, ACL_MTU, L2CAP_MTU, MAX_EVENTS, SCO_MTU, MAX_DEVICES>
{
    /// Maximum number of ACL connections (`MAX_CONNECTIONS`).
    pub const CONNECTION_CAPACITY: usize = MAX_CONNECTIONS;

    /// Maximum number of L2CAP channels (`MAX_L2CAP_CHANNELS`).
    pub const L2CAP_CHANNEL_CAPACITY: usize = MAX_L2CAP_CHANNELS;

    /// Maximum ACL payload buffered by the host (`ACL_MTU`).
    pub const ACL_PAYLOAD_CAPACITY: usize = ACL_MTU;

    /// Maximum L2CAP SDU buffered per channel (`L2CAP_MTU`).
    pub const L2CAP_SDU_CAPACITY: usize = L2CAP_MTU;

    /// Capacity of the application event queue (`MAX_EVENTS`).
    pub const EVENT_CAPACITY: usize = MAX_EVENTS;

    /// Number of event-queue slots reserved for control/state events.
    ///
    /// High-volume data-path events (inquiry results, SCO/L2CAP data and
    /// readiness, SDP records, overruns) cannot occupy these slots, so a burst
    /// of them cannot push a state transition such as `Ready`, `Connected`, or
    /// `Disconnected` out of the queue. State events may use the whole queue;
    /// this is the number of slots high-volume events must leave free.
    pub const STATE_EVENT_RESERVE: usize = if MAX_EVENTS > 1 {
        MAX_EVENTS.div_ceil(4)
    } else {
        0
    };

    /// Maximum synchronous payload buffered per link, in octets.
    ///
    /// `SCO_MTU` bounds each link buffer, but the HCI Synchronous Data
    /// `Data_Total_Length` field is one octet (Vol 4 Part E §5.4.3), so the
    /// usable payload is capped at 255 octets even when `SCO_MTU` is larger.
    pub const SCO_PAYLOAD_CAPACITY: usize = if SCO_MTU > u8::MAX as usize {
        u8::MAX as usize
    } else {
        SCO_MTU
    };

    /// Maximum number of cached inquiry/name devices (`MAX_DEVICES`).
    pub const DEVICE_CAPACITY: usize = MAX_DEVICES;

    /// Maximum encoded HCI command packet, including the type octet.
    ///
    /// Size a command buffer with this value. An HCI command is at most one
    /// type octet, two opcode octets, one length octet, and 255 parameters.
    pub const MAX_COMMAND_LEN: usize = 259;

    /// Maximum outbound ACL fragment payload, in octets.
    ///
    /// This is the buffer [`Self::poll_acl`] needs. The stack never emits a
    /// fragment larger than [`Self::max_acl_fragment`].
    pub const MAX_ACL_FRAGMENT: usize = ACL_MTU;

    /// Maximum outbound synchronous packet payload, in octets.
    ///
    /// This is the buffer [`Self::poll_sco`] needs. The stack never emits a
    /// packet larger than [`Self::max_sco_packet`], and the one-octet
    /// `Data_Total_Length` caps both at 255 octets.
    pub const MAX_SCO_PACKET: usize = Self::SCO_PAYLOAD_CAPACITY;

    /// Maximum inbound controller packet, in octets, including the type octet.
    ///
    /// This is the receive buffer a transport needs for one complete packet
    /// from the controller. It is the largest of:
    ///
    /// - one HCI ACL Data packet: one type octet, four header octets, and
    ///   `ACL_MTU` payload (Vol 4 Part E §5.4.2);
    /// - one HCI Event packet: one type octet, two header octets, and the 255
    ///   parameter octets the Host must be able to accept (Vol 4 Part E
    ///   §5.4.4);
    /// - one HCI Synchronous Data packet: one type octet, three header octets,
    ///   and at most `min(SCO_MTU, 255)` payload (Vol 4 Part E §5.4.3).
    ///
    /// A small `ACL_MTU` therefore does not shrink the buffer below the
    /// mandatory 258-octet event packet or the synchronous packet bound.
    pub const MAX_CONTROLLER_PACKET: usize = {
        let acl = ACL_MTU + 5;
        let event = 258;
        let sync = 4 + Self::SCO_PAYLOAD_CAPACITY;
        let largest = if acl > event { acl } else { event };
        if largest > sync { largest } else { sync }
    };

    /// Creates a stack in the uninitialized state.
    #[must_use]
    pub fn new(config: HostConfig) -> Self {
        let mut config = config;
        // Correct out-of-range parameters up front so initialization always
        // writes legal values and the local timers use the same corrected
        // values as the controller.
        config.page_timeout = config.page_timeout.max(PAGE_TIMEOUT_MIN);
        config.connection_accept_timeout = config
            .connection_accept_timeout
            .clamp(CONNECTION_ACCEPT_TIMEOUT_MIN, CONNECTION_ACCEPT_TIMEOUT_MAX);
        let mut l2cap = L2capState::new(config.l2cap_rtx, config.l2cap_ertx);
        let sdp = SdpState::new(config.sdp);
        let sdp_config_error = sdp.config_error();
        if sdp.server_enabled() {
            let _ = l2cap.register_psm_reserved(SDP_PSM, PsmPolicy::accepting(DEFAULT_MTU));
        }
        let accept_incoming_sco = config.accept_incoming_sco;
        let mut stack = Self {
            config,
            now: Instant::ZERO,
            hci: HciState::new(),
            init: InitState::Idle,
            gap: GapState::new(),
            l2cap,
            sdp,
            sco: ScoState::new(accept_incoming_sco),
            sco_delivered: None,
            events: Deque::new(),
            pending_payload: None,
            events_dropped: 0,
            state_events_dropped: 0,
            pairing_authentication_requirements: None,
            commands: Deque::new(),
            in_flight: None,
            #[cfg(feature = "raw-acl")]
            acl_tx: AclTxState::new(),
        };
        if let Some(error) = sdp_config_error {
            stack.push_event(EventMeta::SdpServerConfigError { error });
        }
        stack
    }

    // ---- state accessors ----

    /// Returns whether initialization completed successfully.
    ///
    /// This is `false` while a transport fault is active, because the host
    /// cannot emit commands until the controller is reset.
    #[must_use]
    pub const fn is_initialized(&self) -> bool {
        matches!(self.init, InitState::Complete)
    }

    /// Returns whether the controller must be reset before it can be used again.
    ///
    /// This is set after a runtime command timed out (the controller never
    /// returned the command credit, so the host stops the command channel
    /// instead of inventing one) and after the controller reports a `Hardware
    /// Error`, which leaves it expecting an `HCI_Reset`. Queued work is not
    /// emitted until the application resets the controller through
    /// [`Self::retry_init`].
    #[must_use]
    pub const fn is_faulted(&self) -> bool {
        matches!(self.init, InitState::Faulted)
    }

    /// Returns the local BD_ADDR once it has been read from the controller.
    pub const fn bd_addr(&self) -> Option<BdAddr> {
        if self.hci.has_bd_addr {
            Some(self.hci.bd_addr)
        } else {
            None
        }
    }

    /// Returns the local version information once it has been read.
    pub const fn local_version(&self) -> Option<LocalVersion> {
        self.hci.local_version
    }

    /// Returns whether the controller accepted `Write Secure Connections Host
    /// Support` during initialization.
    ///
    /// This is the "Host and Controller support Secure Connections" condition
    /// that selects the extended OOB data reply (Vol 4 Part E §7.7.44).
    #[must_use]
    pub const fn secure_connections_host_support(&self) -> bool {
        self.hci.secure_connections_host_support
    }

    /// Returns the controller ACL payload limit, or zero before it is known.
    #[must_use]
    pub const fn controller_acl_mtu(&self) -> u16 {
        self.hci.acl_mtu
    }

    /// Returns the ACL buffer count the controller advertised, or zero before it
    /// is known.
    #[must_use]
    pub const fn controller_acl_packets(&self) -> u16 {
        self.hci.acl_total_packets
    }

    /// Returns whether the host-to-controller ACL credit limit is active.
    ///
    /// This becomes true once `Read Buffer Size` reports the controller's ACL
    /// packet count. It is independent of controller-to-host flow control and
    /// of [`HostConfig::controller_to_host_flow_control`].
    #[must_use]
    pub const fn acl_flow_control(&self) -> bool {
        self.hci.acl_flow_control
    }

    /// Returns whether controller-to-host flow control covers synchronous
    /// data.
    ///
    /// This is true only when the combined ACL + synchronous value was
    /// accepted during initialization. A controller that rejects it falls back
    /// to ACL-only flow control, and this stays false while ACL flow control
    /// remains enabled. It covers the inbound direction only: whether the
    /// controller returns completions for synchronous packets the host sends is
    /// reported by [`Self::sco_host_to_controller_flow_control`].
    #[must_use]
    pub const fn sco_controller_to_host_flow_control(&self) -> bool {
        self.hci.sco_host_flow_control
    }

    /// Returns whether the controller reports completions for synchronous
    /// packets sent from the host.
    ///
    /// This is true only when `Write Synchronous Flow Control Enable` was sent
    /// during initialization and completed with success. It is independent of
    /// [`Self::sco_controller_to_host_flow_control`], which covers the opposite
    /// direction. When this is false, the controller will not return the
    /// host-to-controller synchronous buffers, so the advertised
    /// `Total_Num_Synchronous_Data_Packets` is the link's entire credit budget
    /// unless [`HostConfig::sco_missing_completion_quirk`] is enabled.
    #[must_use]
    pub const fn sco_host_to_controller_flow_control(&self) -> bool {
        self.hci.sco_flow_control_enabled
    }

    /// Returns the HCI command credits currently reported by the controller.
    #[must_use]
    pub const fn command_credits(&self) -> u8 {
        self.hci.command_credits
    }

    /// Returns the number of ACL fragments awaiting a completion event.
    #[must_use]
    pub const fn outstanding_acl_packets(&self) -> u16 {
        self.hci.acl_outstanding
    }

    /// Returns the number of ACL fragments outstanding on one connection.
    pub fn outstanding_acl_packets_for(&self, handle: ConnHandle) -> Option<u16> {
        self.gap
            .connection(handle)
            .map(|connection| connection.outstanding_acl)
    }

    /// Returns the controller synchronous payload limit, or zero before it is
    /// known or when the controller does not support SCO/eSCO over HCI.
    #[must_use]
    pub const fn controller_sco_mtu(&self) -> u8 {
        self.hci.sco_mtu
    }

    /// Returns the synchronous packet count the controller advertised, or zero
    /// before `Read Buffer Size` has been processed.
    ///
    /// A zero count means the controller does not support SCO or eSCO over HCI
    /// (Vol 4 Part E §7.4.5).
    #[must_use]
    pub const fn controller_sco_packets(&self) -> u16 {
        self.hci.sco_total_packets
    }

    /// Returns whether the controller supports SCO/eSCO over HCI.
    ///
    /// This is true only when `Read Buffer Size` reported both a non-zero
    /// `Total_Num_Synchronous_Data_Packets` and a non-zero
    /// `Synchronous_Data_Packet_Length` (Vol 4 Part E §4.1.1 and §7.4.5). A
    /// controller with zero synchronous packet buffers does not support SCO or
    /// eSCO over HCI, and the stack then refuses to establish synchronous
    /// links or emit synchronous data packets.
    #[must_use]
    pub const fn controller_supports_sco_over_hci(&self) -> bool {
        self.hci.controller_supports_sco_over_hci()
    }

    /// Returns the number of completed-packet reports for unknown handles.
    #[must_use]
    pub const fn unknown_completed_packets(&self) -> u32 {
        self.hci.unknown_completed_packets
    }

    /// Returns the local supported LMP features once they have been read.
    ///
    /// This is page 0 of the feature mask, read by `Read Local Supported
    /// Features`.
    #[must_use]
    pub const fn local_features(&self) -> [u8; 8] {
        match self.hci.local_feature_pages[0] {
            Some(features) => features,
            None => [0; 8],
        }
    }

    /// Returns local LMP feature page `page`, if it has been read.
    ///
    /// Page 0 is read by `Read Local Supported Features`; extended pages (such
    /// as page 2, which carries Secure Connections Controller Support at bit
    /// 136) are read with `Read Local Extended Features` when the controller
    /// supports it.
    #[must_use]
    pub fn local_feature_page(&self, page: u8) -> Option<[u8; 8]> {
        self.hci
            .local_feature_pages
            .get(usize::from(page))
            .copied()
            .flatten()
    }

    /// Returns whether the local LMP feature bit `bit` is set.
    ///
    /// Bits 0..64 come from page 0; higher bits come from an extended page that
    /// was read during initialization and are reported clear when that page is
    /// unavailable.
    #[must_use]
    pub fn local_feature(&self, bit: u16) -> bool {
        let page = u8::try_from(bit / 64).unwrap_or(u8::MAX);
        let Some(features) = self.local_feature_page(page) else {
            return false;
        };
        let bit_in_page = usize::from(bit % 64);
        features[bit_in_page / 8] & (1u8 << (bit_in_page % 8)) != 0
    }

    /// Returns the controller's `Supported_Commands` bit mask once it has been
    /// read by `Read Local Supported Commands`.
    #[must_use]
    pub const fn local_supported_commands(&self) -> Option<[u8; 64]> {
        self.hci.local_supported_commands
    }

    /// Returns the stage currently running, or the stage that failed.
    ///
    /// Returns `None` after a runtime transport fault; use
    /// [`Self::is_faulted`] to distinguish that state from a completed or idle
    /// initialization.
    pub const fn init_stage(&self) -> Option<InitStage> {
        match self.init {
            InitState::Running(stage) | InitState::Failed(stage) => Some(stage),
            InitState::Idle | InitState::Complete | InitState::Faulted => None,
        }
    }

    /// Returns the number of events dropped because the event queue was full.
    ///
    /// This includes [`Self::state_events_dropped`]. High-volume data-path
    /// events cannot consume the capacity reserved by
    /// [`Self::STATE_EVENT_RESERVE`], so a non-zero value here is normally a
    /// burst of droppable events.
    #[must_use]
    pub const fn events_dropped(&self) -> u32 {
        self.events_dropped
    }

    /// Returns the number of control/state events dropped because the event
    /// queue was full.
    ///
    /// This is a subset of [`Self::events_dropped`]. It is non-zero only when
    /// state events alone fill the queue, because the queue keeps
    /// [`Self::STATE_EVENT_RESERVE`] slots free from high-volume events. A
    /// non-zero value means the application missed a control or state
    /// transition and should treat its view of the stack as stale.
    #[must_use]
    pub const fn state_events_dropped(&self) -> u32 {
        self.state_events_dropped
    }

    /// Returns an iterator over established ACL connections.
    pub fn connections(&self) -> impl Iterator<Item = ConnectionInfo> + '_ {
        self.gap.connection_infos()
    }

    /// Returns a snapshot of the connection with `handle`, if any.
    pub fn connection(&self, handle: ConnHandle) -> Option<ConnectionInfo> {
        self.gap.connection_info(handle)
    }

    /// Returns the current security state of a connection.
    pub fn security(&self, handle: ConnHandle) -> Option<SecurityState> {
        self.gap
            .connection(handle)
            .map(|connection| connection.security)
    }

    /// Returns the peer's feature page 0, once it has been read.
    pub fn peer_features(&self, handle: ConnHandle) -> Option<[u8; 8]> {
        self.gap
            .connection(handle)
            .and_then(|connection| connection.features)
    }

    /// Returns the link supervision timeout the controller confirmed for
    /// `handle`, in 0.625 ms baseband slots.
    ///
    /// The value is `None` until a `Write Link Supervision Timeout` for the
    /// link — issued from [`HostConfig::link_supervision_timeout`] when it
    /// connects, or by [`Self::set_link_supervision_timeout`] — completes
    /// successfully. A rejected or timed-out write keeps the previous value.
    pub fn link_supervision_timeout(&self, handle: ConnHandle) -> Option<u16> {
        self.gap
            .connection(handle)
            .and_then(|connection| connection.link_supervision_timeout)
    }

    /// Returns an iterator over the bounded device cache.
    pub fn devices(&self) -> impl Iterator<Item = DeviceInfo<'_>> + '_ {
        self.gap.device_infos()
    }
}

struct HciState {
    bd_addr: BdAddr,
    has_bd_addr: bool,
    acl_mtu: u16,
    sco_mtu: u8,
    acl_total_packets: u16,
    sco_total_packets: u16,
    acl_outstanding: u16,
    sco_outstanding: u16,
    /// Whether the host-to-controller ACL credit limit is active.
    ///
    /// Set once `Read Buffer Size` reports the controller's ACL packet count.
    /// This direction is independent of `Set Controller To Host Flow Control`,
    /// which enables controller-to-host flow control.
    acl_flow_control: bool,
    /// Whether controller-to-host flow control is enabled.
    ///
    /// Set once `Set Controller To Host Flow Control` succeeds. The host must
    /// then return ACL buffers with `Host Number Of Completed Packets`,
    /// otherwise the controller stops delivering ACL data after the advertised
    /// `HostBufferSize` count is used. A rejected `Host Buffer Size` therefore
    /// fails initialization while this is set instead of clearing the flag
    /// while the controller remains in flow-controlled mode.
    host_flow_control: bool,
    /// Whether controller-to-host flow control covers synchronous data.
    ///
    /// Set only when the combined ACL + synchronous value (`0x03`) was
    /// accepted. When false, the host must not report completions for SCO/eSCO
    /// handles and advertises zero synchronous buffers.
    sco_host_flow_control: bool,
    /// Whether the controller rejected the combined flow-control value and the
    /// stage fell back to ACL-only (`0x01`).
    sco_flow_control_fallback: bool,
    /// Whether `Write Synchronous Flow Control Enable` succeeded, so the
    /// controller reports completions for synchronous packets sent from the
    /// host. This is the state that replenishes the advertised
    /// `Total_Num_Synchronous_Data_Packets`.
    sco_flow_control_enabled: bool,
    /// Whether the missing-synchronous-completion diagnostic has been logged.
    sco_missing_completions_logged: bool,
    command_credits: u8,
    local_version: Option<LocalVersion>,
    /// Local LMP feature pages, indexed by page number (0..=2). `None` means the
    /// page has not been read from the controller.
    local_feature_pages: [Option<[u8; 8]>; LOCAL_FEATURE_PAGES],
    /// The 64-octet `Supported_Commands` bit mask from `Read Local Supported
    /// Commands`, or `None` when the controller did not provide it.
    local_supported_commands: Option<[u8; 64]>,
    /// Whether `Write Secure Connections Host Support(true)` succeeded.
    ///
    /// The optional command is skipped when the controller cannot support it,
    /// so this is the authoritative record of Secure Connections host support
    /// for selecting the extended OOB data reply.
    secure_connections_host_support: bool,
    unknown_completed_packets: u32,
    /// Inbound ACL/synchronous buffer returns for handles with no live link.
    ///
    /// A packet consumed for a stale or unknown handle still frees a controller
    /// buffer (Vol 4 Part E §4.2, §7.3.40), so the completion cannot be tied to
    /// the connection or synchronous-link table.
    unknown_host_completions: [Option<(ConnHandle, u32)>; MAX_UNKNOWN_COMPLETION_HANDLES],
    /// Aggregated completions for unknown handles that did not fit in
    /// `unknown_host_completions`.
    ///
    /// The controller's host-buffer credit is a total per link type (Vol 4
    /// Part E §7.3.39, §7.3.40), and every handle here is already outside the
    /// live connection table. Folding overflow counts into one completion
    /// paired with an unknown packet's handle keeps the credit lossless
    /// instead of dropping it when the bounded per-handle table is full.
    unknown_host_completion_overflow: Option<(ConnHandle, u32)>,
}

impl HciState {
    const fn new() -> Self {
        Self {
            bd_addr: BdAddr::NULL,
            has_bd_addr: false,
            acl_mtu: 0,
            sco_mtu: 0,
            acl_total_packets: 0,
            sco_total_packets: 0,
            acl_outstanding: 0,
            sco_outstanding: 0,
            acl_flow_control: false,
            host_flow_control: false,
            sco_host_flow_control: false,
            sco_flow_control_fallback: false,
            sco_flow_control_enabled: false,
            sco_missing_completions_logged: false,
            // The host starts with one command credit until the controller
            // reports the real value.
            command_credits: 1,
            local_version: None,
            local_feature_pages: [None; LOCAL_FEATURE_PAGES],
            local_supported_commands: None,
            secure_connections_host_support: false,
            unknown_completed_packets: 0,
            unknown_host_completions: [None; MAX_UNKNOWN_COMPLETION_HANDLES],
            unknown_host_completion_overflow: None,
        }
    }

    const fn controller_supports_sco_over_hci(&self) -> bool {
        self.sco_total_packets != 0 && self.sco_mtu != 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_stack() -> Host<4, 8, 16, 672, 16> {
        Host::new(HostConfig::default())
    }

    #[test]
    fn command_timeout_fails_initialization() {
        let now = Instant::from_micros(0);
        let mut stack = test_stack();
        stack.init(now);

        let command = stack.poll_command().unwrap();
        assert_eq!(command.opcode(), bt_core::hci::codes::op::RESET);
        let deadline = stack.next_deadline().unwrap();

        stack.handle_timeout(deadline);
        assert!(stack.next_deadline().is_none());
        assert!(!stack.is_initialized());
        // A timeout during initialization is an init failure, not a runtime
        // transport fault: `InitFailed` plus `retry_init` already recover it.
        assert!(!stack.is_faulted());

        let event = stack.poll_event().unwrap();
        assert_eq!(
            event,
            Event::InitFailed {
                stage: InitStage::Reset,
                status: Status::HOST_TIMEOUT,
            }
        );
    }

    #[test]
    fn retry_init_asks_the_controller_again() {
        let now = Instant::from_micros(0);
        let mut stack = test_stack();
        stack.init(now);

        let command = stack.poll_command().unwrap();
        assert_eq!(command.opcode(), bt_core::hci::codes::op::RESET);
        stack.handle_timeout(stack.next_deadline().unwrap());
        let _ = stack.poll_event().unwrap();
        assert!(!stack.is_initialized());

        // A failed attempt is otherwise final for the stack's lifetime.
        assert!(stack.retry_init(now));
        assert!(!stack.is_initialized());

        // The sequence starts over from the reset, with a credit to send it.
        assert_eq!(stack.command_credits(), 1);
        let command = stack.poll_command().unwrap();
        assert_eq!(command.opcode(), bt_core::hci::codes::op::RESET);
    }

    #[test]
    fn runtime_command_timeout_enters_fault_and_retry_init_recovers() {
        let now = Instant::from_micros(0);
        let mut stack = test_stack();
        // Pretend initialization finished normally.
        stack.init = InitState::Complete;
        stack.hci.command_credits = 1;

        stack
            .enqueue_command(
                CommandContext::GapConfig(ConfigKind::PageTimeout),
                Command::WritePageTimeout(0x2000),
            )
            .unwrap();
        let opcode = bt_core::hci::codes::op::WRITE_PAGE_TIMEOUT;
        let command = stack.poll_command().unwrap();
        assert_eq!(command.opcode(), opcode);
        assert_eq!(stack.command_credits(), 0);

        stack.handle_timeout(stack.next_deadline().unwrap());

        assert!(stack.is_faulted());
        assert!(!stack.is_initialized());
        assert_eq!(stack.init_stage(), None);
        assert!(stack.next_deadline().is_none());
        assert!(stack.poll_command().is_none());

        // A late completion for the timed-out command is stale: it must not
        // restore the credit or complete the operation a second time.
        let mut event = [0u8; 4];
        event[0] = 1; // Num_HCI_Command_Packets
        event[1..3].copy_from_slice(&opcode.to_le_bytes());
        event[3] = Status::SUCCESS.raw();
        stack
            .handle_hci_event(
                now,
                bt_core::hci::codes::event_code::COMMAND_COMPLETE,
                &event,
            )
            .unwrap();
        let mut status_event = [0u8; 4];
        status_event[0] = Status::SUCCESS.raw();
        status_event[1] = 1; // Num_HCI_Command_Packets
        status_event[2..].copy_from_slice(&opcode.to_le_bytes());
        stack
            .handle_hci_event(
                now,
                bt_core::hci::codes::event_code::COMMAND_STATUS,
                &status_event,
            )
            .unwrap();
        assert_eq!(stack.command_credits(), 0);
        assert!(stack.is_faulted());
        assert!(stack.poll_command().is_none());

        // Only the explicit reset path restores a credit, and it starts from
        // the single credit the reset needs.
        assert!(stack.retry_init(now));
        assert!(!stack.is_faulted());
        assert_eq!(stack.command_credits(), 1);
        let command = stack.poll_command().unwrap();
        assert_eq!(command.opcode(), bt_core::hci::codes::op::RESET);
    }

    #[test]
    fn hardware_error_enters_fault_and_retry_init_recovers() {
        let now = Instant::from_micros(0);
        let mut stack = test_stack();
        // Pretend initialization finished normally.
        stack.init = InitState::Complete;

        stack
            .handle_hci_event(
                now,
                bt_core::hci::codes::event_code::HARDWARE_ERROR,
                &[0x42],
            )
            .unwrap();

        // The application is told about the failure, and the host stops
        // emitting commands because the controller expects an `HCI_Reset`.
        assert_eq!(
            stack.poll_event(),
            Some(Event::HardwareError { code: 0x42 })
        );
        assert!(stack.is_faulted());
        assert!(!stack.is_initialized());
        assert_eq!(stack.init_stage(), None);
        assert!(stack.poll_command().is_none());

        // `retry_init` is now the documented recovery path.
        assert!(stack.retry_init(now));
        assert!(!stack.is_faulted());
        assert_eq!(stack.command_credits(), 1);
        let command = stack.poll_command().unwrap();
        assert_eq!(command.opcode(), bt_core::hci::codes::op::RESET);
    }

    #[test]
    fn hardware_error_before_init_does_not_block_the_first_init() {
        let now = Instant::from_micros(0);
        let mut stack = test_stack();

        stack
            .handle_hci_event(
                now,
                bt_core::hci::codes::event_code::HARDWARE_ERROR,
                &[0x42],
            )
            .unwrap();

        // No controller session exists yet, and `init` already starts with a
        // reset, so the host is not faulted and `init` still runs.
        assert!(!stack.is_faulted());
        assert_eq!(
            stack.poll_event(),
            Some(Event::HardwareError { code: 0x42 })
        );

        stack.init(now);
        let command = stack.poll_command().unwrap();
        assert_eq!(command.opcode(), bt_core::hci::codes::op::RESET);
    }

    #[test]
    fn config_command_applies_value_only_after_success() {
        let mut stack = test_stack();
        stack.init = InitState::Complete;
        stack.hci.command_credits = 1;

        let before = stack.config.page_timeout;
        stack.set_page_timeout(0x1234).unwrap();
        assert_eq!(
            stack.config.page_timeout, before,
            "the cached value must not move before the controller answers"
        );

        let command = stack.poll_command().expect("page timeout command");
        assert_eq!(
            command.opcode(),
            bt_core::hci::codes::op::WRITE_PAGE_TIMEOUT
        );
        stack
            .handle_command_complete(1, command.opcode(), &[Status::SUCCESS.raw()])
            .unwrap();

        assert_eq!(stack.config.page_timeout, 0x1234);
        assert_eq!(
            stack.poll_event(),
            Some(Event::ConfigChanged {
                kind: ConfigKind::PageTimeout,
                status: Status::SUCCESS,
            })
        );
        assert!(stack.poll_event().is_none());
    }

    #[test]
    fn rejected_config_command_keeps_cached_value_and_reports_failure() {
        let mut stack = test_stack();
        stack.init = InitState::Complete;
        stack.hci.command_credits = 1;

        let before = stack.config.scan_enable;
        stack.set_scan_enable(ScanEnable::Both).unwrap();
        assert_eq!(stack.config.scan_enable, before);

        let command = stack.poll_command().expect("scan enable command");
        stack
            .handle_command_complete(1, command.opcode(), &[Status::COMMAND_DISALLOWED.raw()])
            .unwrap();

        assert_eq!(stack.config.scan_enable, before);
        assert_eq!(
            stack.poll_event(),
            Some(Event::ConfigChanged {
                kind: ConfigKind::ScanEnable,
                status: Status::COMMAND_DISALLOWED,
            })
        );
    }

    #[test]
    fn scan_configuration_commands_apply_only_after_success() {
        let mut stack = test_stack();
        stack.init = InitState::Complete;
        stack.hci.command_credits = 1;

        let activity = ScanActivity::new(0x0800, 0x0012).unwrap();
        assert_eq!(stack.config.page_scan_activity, None);
        stack.set_page_scan_activity(activity).unwrap();
        assert_eq!(stack.config.page_scan_activity, None);

        let command = stack.poll_command().expect("page scan activity command");
        assert_eq!(
            command.opcode(),
            bt_core::hci::codes::op::WRITE_PAGE_SCAN_ACTIVITY
        );
        stack
            .handle_command_complete(1, command.opcode(), &[Status::SUCCESS.raw()])
            .unwrap();

        assert_eq!(stack.config.page_scan_activity, Some(activity));
        assert_eq!(
            stack.poll_event(),
            Some(Event::ConfigChanged {
                kind: ConfigKind::PageScanActivity,
                status: Status::SUCCESS,
            })
        );
    }

    #[test]
    fn rejected_scan_type_write_keeps_the_previous_value() {
        let mut stack = test_stack();
        stack.init = InitState::Complete;
        stack.hci.command_credits = 1;
        stack.config.inquiry_scan_type = Some(ScanType::Standard);

        stack.set_inquiry_scan_type(ScanType::Interlaced).unwrap();
        let command = stack.poll_command().expect("inquiry scan type command");
        stack
            .handle_command_complete(1, command.opcode(), &[Status::COMMAND_DISALLOWED.raw()])
            .unwrap();

        assert_eq!(stack.config.inquiry_scan_type, Some(ScanType::Standard));
        assert_eq!(
            stack.poll_event(),
            Some(Event::ConfigChanged {
                kind: ConfigKind::InquiryScanType,
                status: Status::COMMAND_DISALLOWED,
            })
        );
    }

    #[test]
    fn discoverable_and_connectable_compose_with_queued_scan_requests() {
        let mut stack = test_stack();
        stack.init = InitState::Complete;
        stack.hci.command_credits = 1;

        // Both requests are outstanding at once: the second must build on the
        // first value even though it is not cached yet.
        stack.set_discoverable(true).unwrap();
        stack.set_connectable(true).unwrap();

        let first = stack.poll_command().expect("discoverable command");
        assert_eq!(first, Command::WriteScanEnable(ScanEnable::Inquiry));
        stack
            .handle_command_complete(1, first.opcode(), &[Status::SUCCESS.raw()])
            .unwrap();
        let _ = stack.poll_event();

        let second = stack.poll_command().expect("connectable command");
        assert_eq!(second, Command::WriteScanEnable(ScanEnable::Both));
    }

    #[test]
    fn timed_out_config_command_keeps_cached_value_and_reports_failure() {
        let mut stack = test_stack();
        stack.init = InitState::Complete;
        stack.hci.command_credits = 1;

        let before = stack.config.page_timeout;
        stack.set_page_timeout(0x1234).unwrap();
        let _ = stack.poll_command().expect("page timeout command");

        stack.handle_timeout(stack.next_deadline().expect("command deadline"));

        assert!(stack.is_faulted());
        assert_eq!(stack.config.page_timeout, before);
        assert_eq!(
            stack.poll_event(),
            Some(Event::ConfigChanged {
                kind: ConfigKind::PageTimeout,
                status: Status::HOST_TIMEOUT,
            })
        );
    }

    #[test]
    fn page_timeout_rejects_zero() {
        let mut stack = test_stack();
        stack.init = InitState::Complete;
        stack.hci.command_credits = 1;

        assert_eq!(stack.set_page_timeout(0), Err(Error::InvalidParameter));
        assert!(stack.poll_command().is_none());

        stack.set_page_timeout(0x0001).unwrap();
        assert!(stack.poll_command().is_some());
    }

    #[test]
    fn config_timeouts_are_clamped_at_construction() {
        let config = HostConfig {
            page_timeout: 0,
            connection_accept_timeout: 0xffff,
            ..HostConfig::default()
        };
        let stack: Host = Host::new(config);
        assert_eq!(stack.config.page_timeout, 0x0001);
        assert_eq!(stack.config.connection_accept_timeout, 0xb540);

        let config = HostConfig {
            page_timeout: 0xffff,
            connection_accept_timeout: 0,
            ..HostConfig::default()
        };
        let stack: Host = Host::new(config);
        assert_eq!(stack.config.page_timeout, 0xffff);
        assert_eq!(stack.config.connection_accept_timeout, 0x0001);
    }

    #[test]
    fn connection_accept_timeout_rejects_out_of_range() {
        let mut stack = test_stack();
        stack.init = InitState::Complete;
        stack.hci.command_credits = 1;

        assert_eq!(
            stack.set_connection_accept_timeout(0),
            Err(Error::InvalidParameter)
        );
        assert_eq!(
            stack.set_connection_accept_timeout(0xb541),
            Err(Error::InvalidParameter)
        );
        assert!(stack.poll_command().is_none());

        stack.set_connection_accept_timeout(0xb540).unwrap();
        assert!(stack.poll_command().is_some());
    }

    #[test]
    fn voice_setting_rejects_reserved_bits() {
        let mut stack = test_stack();
        stack.init = InitState::Complete;
        stack.hci.command_credits = 1;

        // Bits 10–15 are reserved.
        assert_eq!(
            stack.set_voice_setting(VoiceSetting::new(0x0400)),
            Err(Error::InvalidParameter)
        );
        // Input coding format 3 is reserved for future use.
        assert_eq!(
            stack.set_voice_setting(VoiceSetting::new(0x0300)),
            Err(Error::InvalidParameter)
        );
        assert!(stack.poll_command().is_none());

        stack.set_voice_setting(VoiceSetting::TRANSPARENT).unwrap();
        assert!(stack.poll_command().is_some());
    }

    #[test]
    fn link_supervision_timeout_is_cached_only_after_success() {
        let now = Instant::from_micros(0);
        let mut stack = test_stack();
        stack.init = InitState::Complete;
        stack.hci.command_credits = 1;
        let handle = ConnHandle::new(3).unwrap();
        let addr = BdAddr::new([6, 5, 4, 3, 2, 1]);

        stack.connect(now, addr).unwrap();
        stack
            .handle_connection_complete(
                Status::SUCCESS,
                handle,
                addr,
                ACL_LINK_TYPE,
                EncryptionEnabled::Off,
            )
            .unwrap();
        // Discard the queued create-connection and automatic link-info commands.
        stack.commands.clear();
        assert!(matches!(stack.poll_event(), Some(Event::Connected { .. })));

        stack.set_link_supervision_timeout(handle, 0x0c80).unwrap();
        let command = stack.poll_command().expect("link supervision command");
        assert_eq!(
            command.opcode(),
            bt_core::hci::codes::op::WRITE_LINK_SUPERVISION_TIMEOUT
        );
        assert_eq!(stack.link_supervision_timeout(handle), None);

        stack
            .handle_command_complete(1, command.opcode(), &[Status::SUCCESS.raw()])
            .unwrap();
        assert_eq!(stack.link_supervision_timeout(handle), Some(0x0c80));
        assert_eq!(
            stack.poll_event(),
            Some(Event::ConfigChanged {
                kind: ConfigKind::LinkSupervisionTimeout,
                status: Status::SUCCESS,
            })
        );

        // A rejected write keeps the previously confirmed value.
        stack.set_link_supervision_timeout(handle, 0x2000).unwrap();
        let command = stack
            .poll_command()
            .expect("second link supervision command");
        stack
            .handle_command_complete(1, command.opcode(), &[Status::COMMAND_DISALLOWED.raw()])
            .unwrap();
        assert_eq!(stack.link_supervision_timeout(handle), Some(0x0c80));
        assert_eq!(
            stack.poll_event(),
            Some(Event::ConfigChanged {
                kind: ConfigKind::LinkSupervisionTimeout,
                status: Status::COMMAND_DISALLOWED,
            })
        );
    }

    #[test]
    fn link_supervision_timeout_config_preserves_the_full_hci_range() {
        let stack: Host<4, 8, 16, 672, 16> = Host::new(HostConfig {
            link_supervision_timeout: Some(0x0010),
            ..HostConfig::default()
        });
        assert_eq!(stack.config.link_supervision_timeout, Some(0x0010));

        let stack: Host<4, 8, 16, 672, 16> = Host::new(HostConfig {
            link_supervision_timeout: Some(0),
            ..HostConfig::default()
        });
        assert_eq!(stack.config.link_supervision_timeout, Some(0));

        let stack: Host<4, 8, 16, 672, 16> = Host::new(HostConfig {
            link_supervision_timeout: Some(0xffff),
            ..HostConfig::default()
        });
        assert_eq!(stack.config.link_supervision_timeout, Some(0xffff));
    }

    #[test]
    fn max_controller_packet_covers_event_and_synchronous_bounds() {
        assert_eq!(Host::<4, 8, 16, 672, 16>::MAX_CONTROLLER_PACKET, 258);
        assert_eq!(Host::<4, 8, 1024, 672, 16, 64>::MAX_CONTROLLER_PACKET, 1029);
        assert_eq!(Host::<4, 8, 16, 672, 16, 300>::MAX_CONTROLLER_PACKET, 259);
    }

    #[test]
    fn fault_reports_an_in_flight_command_failure() {
        let now = Instant::from_micros(0);
        let mut stack = test_stack();
        stack.init = InitState::Complete;
        stack.hci.command_credits = 1;

        stack.set_page_timeout(0x1234).unwrap();
        let _ = stack.poll_command().expect("page timeout command");
        stack
            .handle_hci_event(
                now,
                bt_core::hci::codes::event_code::HARDWARE_ERROR,
                &[0x42],
            )
            .unwrap();

        assert_eq!(
            stack.poll_event(),
            Some(Event::HardwareError { code: 0x42 })
        );
        assert_eq!(
            stack.poll_event(),
            Some(Event::ConfigChanged {
                kind: ConfigKind::PageTimeout,
                status: Status::HOST_TIMEOUT,
            })
        );
        assert!(stack.poll_event().is_none());
    }

    #[test]
    fn retry_init_keeps_pending_command_failure_event() {
        let now = Instant::from_micros(0);
        let mut stack = test_stack();
        stack.init = InitState::Complete;
        stack.hci.command_credits = 1;

        stack.set_page_timeout(0x1234).unwrap();
        let _ = stack.poll_command().expect("page timeout command");
        stack
            .handle_hci_event(
                now,
                bt_core::hci::codes::event_code::HARDWARE_ERROR,
                &[0x42],
            )
            .unwrap();
        assert_eq!(
            stack.poll_event(),
            Some(Event::HardwareError { code: 0x42 })
        );

        assert!(stack.retry_init(now));
        assert_eq!(
            stack.poll_event(),
            Some(Event::ConfigChanged {
                kind: ConfigKind::PageTimeout,
                status: Status::HOST_TIMEOUT,
            })
        );
    }

    #[test]
    fn stale_queued_link_supervision_reports_failure() {
        let now = Instant::from_micros(0);
        let mut stack = test_stack();
        stack.init = InitState::Complete;
        stack.hci.command_credits = 1;
        stack.config.allow_role_switch = false;
        let handle = ConnHandle::new(3).unwrap();
        let addr = BdAddr::new([6, 5, 4, 3, 2, 1]);

        stack.connect(now, addr).unwrap();
        stack
            .handle_connection_complete(
                Status::SUCCESS,
                handle,
                addr,
                ACL_LINK_TYPE,
                EncryptionEnabled::Off,
            )
            .unwrap();
        let _ = stack.poll_event();
        stack.commands.clear();

        stack.set_link_supervision_timeout(handle, 0x2000).unwrap();
        stack.drop_lost_link(handle, Status::REMOTE_USER_TERMINATED_CONNECTION);

        assert!(stack.poll_command().is_none());
        assert_eq!(
            stack.poll_event(),
            Some(Event::Disconnected {
                handle,
                addr,
                reason: Status::REMOTE_USER_TERMINATED_CONNECTION,
            })
        );
        assert_eq!(
            stack.poll_event(),
            Some(Event::ConfigChanged {
                kind: ConfigKind::LinkSupervisionTimeout,
                status: Status::HOST_TIMEOUT,
            })
        );
    }

    #[test]
    fn stale_queued_security_reply_reports_failure() {
        let mut stack = test_stack();
        stack.init = InitState::Complete;
        stack.hci.command_credits = 1;
        let addr = BdAddr::new([6, 5, 4, 3, 2, 1]);

        stack.handle_link_key_request(addr);
        let _ = stack.poll_event();
        stack
            .reply_link_key(addr, &LinkKey::new([0x5a; 16]), None)
            .unwrap();
        // The prompt disappears (for example when the link is torn down)
        // before the queued reply reaches the controller.
        stack.gap.remove_security_requests(addr);

        assert!(stack.poll_command().is_none());
        assert_eq!(
            stack.poll_event(),
            Some(Event::SecurityReplyFailed {
                addr,
                kind: crate::gap::SecurityRequestKind::LinkKey,
                status: Status::HOST_TIMEOUT,
                prompt_available: false,
            })
        );
    }

    #[test]
    fn retry_init_is_ignored_unless_initialization_failed() {
        let now = Instant::from_micros(0);
        let mut stack = test_stack();
        assert!(!stack.retry_init(now));

        stack.init(now);
        assert!(!stack.retry_init(now));
    }

    #[test]
    #[cfg(feature = "raw-acl")]
    fn acl_credits_limit_outstanding_fragments() {
        let mut stack = test_stack();
        stack.hci.acl_mtu = 16;
        stack.hci.acl_total_packets = 1;
        let handle = ConnHandle::new(1).unwrap();

        stack
            .queue_acl(handle, PbFlag::Complete, &[1, 2, 3])
            .unwrap();
        let mut out = [0u8; 16];
        let tx = stack.poll_acl(&mut out).unwrap();
        assert_eq!(tx.handle, handle);
        assert_eq!(tx.pb, PbFlag::FirstNonFlushable);
        assert_eq!(tx.data, &[1, 2, 3]);
        assert_eq!(stack.outstanding_acl_packets(), 1);

        assert!(stack.poll_acl(&mut out).is_none());

        let params = [0x01, 0x01, 0x00, 0x01, 0x00];
        stack
            .handle_hci_event(Instant::ZERO, 0x13, &params)
            .unwrap();
        assert_eq!(stack.outstanding_acl_packets(), 0);
        assert!(stack.poll_acl(&mut out).is_none());
    }

    #[test]
    #[cfg(feature = "raw-acl")]
    fn queue_acl_rejects_reserved_pb_and_reserved_handle() {
        let mut stack = test_stack();
        stack.hci.acl_total_packets = 1;
        let handle = ConnHandle::new(1).unwrap();
        let reserved_handle = ConnHandle::from_bits(0x0f00);

        assert_eq!(
            stack.queue_acl(handle, PbFlag::Reserved, &[1]),
            Err(Error::InvalidParameter)
        );
        assert_eq!(
            stack.queue_acl(reserved_handle, PbFlag::Complete, &[1]),
            Err(Error::InvalidParameter)
        );

        let mut out = [0u8; 16];
        assert!(stack.poll_acl(&mut out).is_none());
        assert_eq!(stack.outstanding_acl_packets(), 0);
    }

    #[test]
    #[cfg(feature = "raw-acl")]
    fn raw_acl_never_emits_complete_or_reserved_on_the_wire() {
        let mut stack = test_stack();
        stack.hci.acl_mtu = 4;
        stack.hci.acl_total_packets = 8;
        let handle = ConnHandle::new(2).unwrap();

        stack
            .queue_acl(handle, PbFlag::Complete, &[1, 2, 3])
            .unwrap();
        stack
            .queue_acl(handle, PbFlag::Complete, &[4, 5, 6, 7, 8])
            .unwrap();

        let mut out = [0u8; 4];
        let single = stack.poll_acl(&mut out).unwrap();
        assert_eq!(single.pb, PbFlag::FirstNonFlushable);
        assert_ne!(single.pb.to_bits(), 0b11);

        let first = stack.poll_acl(&mut out).unwrap();
        assert_eq!(first.pb, PbFlag::FirstNonFlushable);
        assert_ne!(first.pb.to_bits(), 0b11);

        let second = stack.poll_acl(&mut out).unwrap();
        assert_eq!(second.pb, PbFlag::Continuing);
    }

    #[test]
    #[cfg(feature = "raw-acl")]
    fn acl_buffer_count_gates_without_controller_to_host_flow_control() {
        let mut stack = test_stack();
        stack.hci.acl_mtu = 16;
        stack.hci.acl_total_packets = 1;
        // Host-to-controller credit accounting is independent of
        // `Set Controller To Host Flow Control`, which enables the opposite
        // direction.
        assert!(!stack.hci.host_flow_control);

        let handle = ConnHandle::new(1).unwrap();
        let mut out = [0u8; 16];
        stack
            .queue_acl(handle, PbFlag::Complete, &[1, 2, 3])
            .unwrap();
        assert!(stack.poll_acl(&mut out).is_some());

        stack
            .queue_acl(handle, PbFlag::Complete, &[4, 5, 6])
            .unwrap();
        assert!(stack.poll_acl(&mut out).is_none());

        // The controller reports the first fragment as completed.
        let params = [0x01, 0x01, 0x00, 0x01, 0x00];
        stack
            .handle_hci_event(Instant::ZERO, 0x13, &params)
            .unwrap();
        let tx = stack.poll_acl(&mut out).unwrap();
        assert_eq!(tx.data, &[4, 5, 6]);
    }

    #[test]
    #[cfg(feature = "raw-acl")]
    fn large_acl_message_is_segmented() {
        let mut stack = test_stack();
        stack.hci.acl_mtu = 4;
        stack.hci.acl_total_packets = 8;
        let handle = ConnHandle::new(2).unwrap();
        let data = [0u8, 1, 2, 3, 4, 5, 6, 7, 8, 9];

        stack.queue_acl(handle, PbFlag::Complete, &data).unwrap();

        let mut out = [0u8; 4];
        let first = stack.poll_acl(&mut out).unwrap();
        assert_eq!(first.pb, PbFlag::FirstNonFlushable);
        assert_eq!(first.data, &data[..4]);

        let second = stack.poll_acl(&mut out).unwrap();
        assert_eq!(second.pb, PbFlag::Continuing);
        assert_eq!(second.data, &data[4..8]);

        let third = stack.poll_acl(&mut out).unwrap();
        assert_eq!(third.pb, PbFlag::Continuing);
        assert_eq!(third.data, &data[8..]);
    }

    #[test]
    #[cfg(feature = "raw-acl")]
    fn flush_occurred_does_not_return_acl_credits_again() {
        let now = Instant::from_micros(0);
        let mut stack = test_stack();
        stack.hci.acl_mtu = 16;
        stack.hci.acl_total_packets = 1;
        let handle = ConnHandle::new(1).unwrap();
        stack
            .gap
            .insert_connection(Connection {
                handle,
                addr: BdAddr::new([1, 2, 3, 4, 5, 6]),
                role: Role::Central,
                encryption_enabled: false,
                security: SecurityState::NONE,
                security_procedure: None,
                pairing_authorized: false,
                local_io_capability: None,
                local_authentication_requirements: None,
                local_oob_data_present: None,
                remote_io_capability: None,
                remote_oob_data_present: false,
                remote_authentication_requirements: AuthenticationRequirements::NONE,
                oob_reinitiate: false,
                features: None,
                extended_features: [None; MAX_FEATURE_PAGE as usize + 1],
                max_feature_page: 0,
                version: None,
                link_info: None,
                disconnecting: false,
                disconnect_deadline: None,
                outstanding_acl: 0,
                host_completions: 0,
                link_supervision_timeout: None,
            })
            .expect("free connection slot");

        stack.queue_acl(handle, PbFlag::Complete, &[1, 2]).unwrap();
        stack.queue_acl(handle, PbFlag::Complete, &[3, 4]).unwrap();
        let mut out = [0u8; 16];
        assert!(stack.poll_acl(&mut out).is_some());
        assert_eq!(stack.outstanding_acl_packets(), 1);
        assert_eq!(stack.outstanding_acl_packets_for(handle), Some(1));

        stack
            .handle_hci_event(
                now,
                bt_core::hci::codes::event_code::FLUSH_OCCURRED,
                &handle.raw().to_le_bytes(),
            )
            .unwrap();
        assert_eq!(
            stack.outstanding_acl_packets(),
            1,
            "Flush Occurred is not a buffer completion"
        );
        assert_eq!(stack.outstanding_acl_packets_for(handle), Some(1));
        assert!(
            stack.poll_acl(&mut out).is_none(),
            "the controller buffer is still occupied until it reports completion"
        );

        // `Number Of Completed Packets` is the sole authority that frees the
        // flushed controller buffers (Vol 4 Part E §4.1.1).
        let params = [1, handle.raw() as u8, (handle.raw() >> 8) as u8, 1, 0];
        stack
            .handle_hci_event(
                now,
                bt_core::hci::codes::event_code::NUMBER_OF_COMPLETED_PACKETS,
                &params,
            )
            .unwrap();
        assert_eq!(stack.outstanding_acl_packets(), 0);
        assert_eq!(stack.outstanding_acl_packets_for(handle), Some(0));
        let second = stack.poll_acl(&mut out).expect("credit restored");
        assert_eq!(second.data, &[3, 4]);
    }

    #[test]
    fn host_completions_continue_while_faulted() {
        let now = Instant::from_micros(0);
        let mut stack = test_stack();
        stack.init = InitState::Faulted;
        stack.hci.host_flow_control = true;
        let unknown = ConnHandle::new(0x0abc).unwrap();

        // The payload is routed to L2CAP, which reports the unknown handle, but
        // the consumed controller buffer must still be returned.
        let _ = stack.handle_acl_data(now, unknown, PbFlag::Complete, &[0, 0, 0, 0]);

        let command = stack
            .poll_command()
            .expect("HNOCP bypasses command credits even while faulted");
        assert_eq!(
            command.opcode(),
            bt_core::hci::codes::op::HOST_NUMBER_OF_COMPLETED_PACKETS
        );
        assert!(stack.poll_command().is_none());
    }

    #[test]
    fn event_queue_overflow_is_observable() {
        let mut stack = test_stack();
        for code in 0..=16u8 {
            stack
                .handle_hci_event(Instant::ZERO, 0x10, &[code])
                .unwrap();
        }

        assert_eq!(stack.events_dropped(), 1);
        assert_eq!(stack.state_events_dropped(), 1);
        let mut count = 0;
        while stack.poll_event().is_some() {
            count += 1;
        }
        assert_eq!(count, 16);
    }

    #[test]
    fn unknown_host_completions_are_lossless_when_the_table_overflows() {
        let now = Instant::from_micros(0);
        let mut stack = test_stack();
        stack.hci.host_flow_control = true;
        let handles: std::vec::Vec<ConnHandle> = (0x0100u16..0x0122)
            .map(|raw| ConnHandle::new(raw).unwrap())
            .collect();
        for &handle in &handles {
            let _ = stack.handle_acl_data(now, handle, PbFlag::Complete, &[0, 0, 0, 0]);
        }

        let mut commands = 0u32;
        let mut completed = 0u32;
        let mut packet = [0u8; 259];
        while let Some(command) = stack.poll_command() {
            assert_eq!(
                command.opcode(),
                bt_core::hci::codes::op::HOST_NUMBER_OF_COMPLETED_PACKETS
            );
            let len = command.encode(&mut packet).unwrap();
            assert_eq!(packet[3], 1);
            let count = u16::from_le_bytes([packet[6], packet[7]]);
            completed += u32::from(count);
            commands += 1;
            assert!(len == 8);
        }
        assert_eq!(completed, handles.len() as u32);
        assert_eq!(
            commands,
            MAX_UNKNOWN_COMPLETION_HANDLES as u32 + 1,
            "the per-handle slots plus one aggregated overflow completion"
        );
    }

    #[test]
    fn rejected_acl_fragments_abort_in_progress_l2cap_reassembly() {
        let now = Instant::from_micros(0);
        let mut stack = test_stack();
        stack.init = InitState::Complete;
        let handle = ConnHandle::new(1).unwrap();
        let addr = BdAddr::new([1, 2, 3, 4, 5, 6]);
        stack.connect(now, addr).unwrap();
        stack
            .handle_connection_complete(
                Status::SUCCESS,
                handle,
                addr,
                ACL_LINK_TYPE,
                EncryptionEnabled::Off,
            )
            .unwrap();
        while stack.poll_event().is_some() {}

        // A signaling Echo Request split over two ACL fragments.
        let pdu = [0x04, 0x00, 0x01, 0x00, 0x08, 0x07, 0x00, 0x00];
        stack
            .handle_acl_data(now, handle, PbFlag::FirstFlushable, &pdu[..6])
            .unwrap();

        // An oversized packet is rejected and aborts the partial PDU.
        assert_eq!(
            stack.handle_acl_data(now, handle, PbFlag::Continuing, &[0u8; 17]),
            Err(Error::BufferTooSmall)
        );
        assert_eq!(
            stack.handle_acl_data(now, handle, PbFlag::Continuing, &pdu[6..]),
            Err(Error::Malformed),
            "the continuation must not append to the dropped fragment"
        );

        // The reserved PB flag does the same.
        stack
            .handle_acl_data(now, handle, PbFlag::FirstFlushable, &pdu[..6])
            .unwrap();
        assert_eq!(
            stack.handle_acl_data(now, handle, PbFlag::Reserved, &[1, 2]),
            Ok(())
        );
        assert_eq!(
            stack.handle_acl_data(now, handle, PbFlag::Continuing, &pdu[6..]),
            Err(Error::Malformed)
        );
        assert!(stack.l2cap_protocol_errors() >= 4);
    }

    #[test]
    #[cfg(feature = "raw-acl")]
    fn reset_discards_queued_raw_acl_fragments() {
        let now = Instant::from_micros(0);
        let mut stack = test_stack();
        stack.init = InitState::Faulted;
        stack.hci.acl_mtu = 16;
        stack.hci.acl_total_packets = 8;
        let handle = ConnHandle::new(1).unwrap();
        stack
            .queue_acl(handle, PbFlag::Complete, &[1, 2, 3, 4, 5])
            .unwrap();

        assert!(stack.retry_init(now));
        // Restore controller data state after the reset without re-queueing
        // raw fragments, to show the old queued message is gone.
        stack.hci.acl_mtu = 16;
        stack.hci.acl_total_packets = 8;
        let mut out = [0u8; 16];
        assert!(stack.poll_acl(&mut out).is_none());
    }
}
