//! The sans-IO stack core: ingress, egress, command scheduling, and bounded
//! queues.

use crate::{debug, error, info, trace, warn};

use crate::collections::{Deque, String, Vec};

use crate::addr::{
    BdAddr, ClassOfDevice, ConnHandle, IoCapabilities, LinkKey, LinkKeyType, PinCode, Role,
};
use crate::error::Error;
use crate::event::Event;
use crate::gap::{
    AUTH_REQUIREMENT_MITM, ConnectionInfo, DeviceInfo, DisconnectReason, Eir, EirAdvertisement,
    InquiryParams, MAX_EIR_LEN, PairingAuthorization, RejectReason, RemoteVersion, ScanEnable,
    SecurityConfig, SecurityRequirements, SecurityState,
    state::{
        Connection, DEFAULT_MAX_DEVICES, GapState, InquiryState, LinkInfoStage, PendingConnect,
        PendingIncoming, PendingPairing, PendingRemoteName, PendingSecurityRequest,
        SecurityProcedure, SecurityRequestKind,
    },
};
use crate::hci::{
    Command, InquiryMode, PbFlag, ScoPcmIntParams, Status,
    codes::{EVENT_MASK_DEFAULT, EVENT_MASK_PAGE_2_DEFAULT, manufacturer},
    event::{self, HciEvent, InquiryResult},
};
use crate::l2cap::{
    ChannelDirection, ChannelId, ChannelInfo, ConnectionResult, DEFAULT_MTU,
    Effects as L2capEffects, ErtmCounters, L2capChannelParams, L2capEvent, L2capState, PsmPolicy,
};
use crate::sco::{
    ESCO_LINK_TYPE, PendingScoIncoming, PendingScoSetup, SCO_LINK_TYPE, ScoInfo, ScoLink,
    ScoLinkType, ScoParams, ScoState, ScoTx, VoiceSetting,
};
use crate::sdp::{
    AttributeList, AttributeRange, ClientEvent, SDP_EFFECTS, SDP_PSM, SdpConfig, SdpError,
    SdpState, Uuid,
};
use crate::time::{Duration, Instant};

/// The maximum number of queued HCI commands.
const MAX_PENDING_COMMANDS: usize = 4;

/// The maximum number of queued outbound ACL messages.
#[cfg(feature = "raw-acl")]
const MAX_PENDING_ACL: usize = 2;

/// The default bandwidth used for basic SCO/eSCO setup commands, in bytes per
/// second.
const DEFAULT_SCO_BANDWIDTH: u32 = 8_000;

/// The HCI link type value for an ACL link.
const ACL_LINK_TYPE: u8 = 0x01;

/// Stack configuration.
#[derive(Clone, Debug)]
pub struct StackConfig {
    /// Local device name written during initialization.
    pub local_name: String<248>,
    /// Local Class of Device.
    pub class_of_device: ClassOfDevice,
    /// Local Extended Inquiry Response written during initialization.
    ///
    /// When `None`, the controller keeps its default (empty) EIR. SDP discovery
    /// remains the authoritative service-discovery path either way.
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
    /// Page timeout in baseband slots (0.625 ms units).
    pub page_timeout: u16,
    /// Connection accept timeout in baseband slots (0.625 ms units).
    pub connection_accept_timeout: u16,
    /// Link supervision timeout applied to each new ACL link, in 0.625 ms
    /// units.
    ///
    /// When `None`, the controller's own value is left in place. Setting a
    /// timeout lets the controller detect and tear down a link whose peer has
    /// disappeared without reporting `Disconnection Complete`; without one,
    /// some controllers keep the dead link and reject a new `Create
    /// Connection` for the same address. The value must be non-zero within
    /// `0x0001..=0xFFFF`.
    pub link_supervision_timeout: Option<u16>,
    /// Security policy used during initialization.
    pub security: SecurityConfig,
    /// Allow the peer to request a role switch during connection setup.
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
    /// [`Stack::accept_connection`], which takes the role from its caller.
    pub accept_role: Role,
    /// Maximum time to wait for a connection procedure to complete.
    pub connect_timeout: Duration,
    /// Configure controller-to-host flow control during initialization.
    ///
    /// The stack advertises the [`Self::host_acl_packets`] and
    /// [`Self::host_sco_packets`] buffers and returns them to the controller
    /// with `Host Number Of Completed Packets` as inbound data is consumed.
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
    /// matching manufacturer, so other controllers are unaffected. When
    /// [`Self::controller_to_host_flow_control`] is also set, the
    /// initialization sequence additionally enables synchronous flow control
    /// reporting.
    pub sco_over_hci: bool,
    /// Host ACL buffer size advertised when controller-to-host flow control is
    /// configured.
    pub host_acl_mtu: u16,
    /// Host ACL packet count advertised when controller-to-host flow control is
    /// configured.
    pub host_acl_packets: u16,
    /// Host synchronous data packet length advertised when controller-to-host
    /// flow control is configured.
    pub host_sco_mtu: u8,
    /// Host synchronous data packet count advertised when controller-to-host
    /// flow control is configured.
    pub host_sco_packets: u16,
    /// Voice setting written during initialization.
    ///
    /// When `None`, the controller keeps its default voice setting.
    pub voice_setting: Option<VoiceSetting>,
    /// Accept incoming SCO/eSCO connection requests.
    ///
    /// When disabled, incoming synchronous connection requests are rejected.
    /// This can also be changed at runtime with
    /// [`Stack::set_sco_acceptance`].
    pub accept_incoming_sco: bool,
    /// Maximum time to wait for a command completion or status event.
    pub command_timeout: Duration,
    /// Signaling retransmission timeout for L2CAP connection and configuration
    /// procedures.
    pub l2cap_rtx: Duration,
    /// Maximum time to wait for an authentication or encryption to complete after
    /// the controller accepted the command.
    pub security_timeout: Duration,
    /// Service Discovery Protocol configuration.
    pub sdp: SdpConfig,
}

impl Default for StackConfig {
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
            page_timeout: 0x2000,
            connection_accept_timeout: 0x1fa0,
            link_supervision_timeout: None,
            security: SecurityConfig::default(),
            allow_role_switch: false,
            auto_accept_connections: false,
            accept_role: Role::Peripheral,
            connect_timeout: Duration::from_secs(10),
            controller_to_host_flow_control: false,
            sco_over_hci: false,
            host_acl_mtu: 1024,
            host_acl_packets: 8,
            host_sco_mtu: 64,
            host_sco_packets: 4,
            voice_setting: None,
            accept_incoming_sco: false,
            command_timeout: Duration::from_secs(5),
            l2cap_rtx: Duration::from_secs(30),
            security_timeout: Duration::from_secs(30),
            sdp: SdpConfig::default(),
        }
    }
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
            Self::ReadLocalSupportedFeatures => Self::SetEventMask,
            Self::SetEventMask => Self::SetEventMaskPage2,
            Self::SetEventMaskPage2 => Self::WriteSimplePairingMode,
            Self::WriteSimplePairingMode => Self::WriteSecureConnectionsHostSupport,
            Self::WriteSecureConnectionsHostSupport => Self::WriteLocalName,
            Self::WriteLocalName => Self::WriteClassOfDevice,
            Self::WriteClassOfDevice => Self::WriteExtendedInquiryResponse,
            Self::WriteExtendedInquiryResponse => Self::WriteInquiryMode,
            Self::WriteInquiryMode => Self::WriteScanEnable,
            Self::WriteScanEnable => Self::WritePageTimeout,
            Self::WritePageTimeout => Self::WriteConnectionAcceptTimeout,
            Self::WriteConnectionAcceptTimeout => Self::WriteAuthenticationEnable,
            Self::WriteAuthenticationEnable => Self::SetControllerToHostFlowControl,
            Self::SetControllerToHostFlowControl => Self::HostBufferSize,
            Self::HostBufferSize => Self::WriteSynchronousFlowControlEnable,
            Self::WriteSynchronousFlowControlEnable => Self::WriteScoRouting,
            Self::WriteScoRouting => Self::WriteVoiceSetting,
            Self::WriteVoiceSetting | Self::Ready => Self::Ready,
        }
    }

    const fn is_optional(self) -> bool {
        matches!(
            self,
            Self::SetEventMaskPage2
                | Self::WriteSimplePairingMode
                | Self::WriteSecureConnectionsHostSupport
                | Self::WriteAuthenticationEnable
                | Self::SetControllerToHostFlowControl
                | Self::HostBufferSize
                | Self::WriteSynchronousFlowControlEnable
                | Self::WriteScoRouting
                | Self::WriteExtendedInquiryResponse
                | Self::WriteInquiryMode
                | Self::WriteVoiceSetting
        )
    }

    #[cfg(any(feature = "log", feature = "defmt"))]
    const fn name(self) -> &'static str {
        match self {
            Self::Reset => "reset",
            Self::ReadLocalVersionInformation => "read-local-version",
            Self::ReadBdAddr => "read-bd-addr",
            Self::ReadBufferSize => "read-buffer-size",
            Self::ReadLocalSupportedFeatures => "read-local-features",
            Self::SetEventMask => "set-event-mask",
            Self::SetEventMaskPage2 => "set-event-mask-page-2",
            Self::WriteSimplePairingMode => "write-simple-pairing-mode",
            Self::WriteSecureConnectionsHostSupport => "write-secure-connections",
            Self::WriteLocalName => "write-local-name",
            Self::WriteClassOfDevice => "write-class-of-device",
            Self::WriteExtendedInquiryResponse => "write-eir",
            Self::WriteInquiryMode => "write-inquiry-mode",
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
    pub pb: PbFlag,
    /// Payload bytes.
    pub data: &'a [u8],
}

/// The sans-IO Bluetooth Classic stack core.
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
pub struct Stack<
    const MAX_CONNECTIONS: usize = 4,
    const MAX_L2CAP_CHANNELS: usize = 8,
    const ACL_MTU: usize = 1024,
    const L2CAP_MTU: usize = 672,
    const MAX_EVENTS: usize = 16,
    const SCO_MTU: usize = 64,
    const MAX_DEVICES: usize = DEFAULT_MAX_DEVICES,
> {
    config: StackConfig,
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
/// Use the `*_CAPACITY` associated constants on [`Stack`] when a test or an
/// application needs the effective bound instead of duplicating the numbers.
#[cfg(not(feature = "alloc"))]
pub type DefaultStack = Stack<4, 8, 1024, 672, 16, 64>;

/// The default stack capacities for the heap-backed build.
///
/// The table capacities are much larger because their storage grows on demand
/// on the heap: the `Stack` object is the same size for every `N`, and memory
/// is only charged for slots that are actually live. The payload bounds match
/// the bounded build so the HCI and adapter buffer contracts do not move.
#[cfg(feature = "alloc")]
pub type DefaultStack = Stack<16, 64, 1024, 672, 128, 64>;

/// The heap-backed stack capacities, named explicitly.
///
/// This is the same layout as the `alloc` build's [`DefaultStack`]. It exists
/// as a separate name for code that wants the heap-backed capacities without
/// depending on which feature set is active.
#[cfg(feature = "alloc")]
pub type HeapStack = Stack<16, 64, 1024, 672, 128, 64>;

/// Names a [`Stack`] with labeled buffer capacities.
///
/// [`Stack`] takes its capacities as positional const generics, and two of them
/// are MTU sizes, so a plain `Stack<...>` is easy to mis-order. This macro takes
/// the same values by name and expands to the type:
///
/// ```
/// type SmallStack = bt_classic_core::stack! {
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
/// type SourceStack = bt_classic_core::stack! {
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
macro_rules! stack {
    (
        connections: $connections:literal,
        channels: $channels:literal,
        acl_mtu: $acl_mtu:literal,
        l2cap_mtu: $l2cap_mtu:literal,
        events: $events:literal,
        sco_mtu: $sco_mtu:literal,
        devices: $devices:literal $(,)?
    ) => {
        $crate::Stack<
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
        $crate::Stack<$connections, $channels, $acl_mtu, $l2cap_mtu, $events, $sco_mtu>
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
> Stack<MAX_CONNECTIONS, MAX_L2CAP_CHANNELS, ACL_MTU, L2CAP_MTU, MAX_EVENTS, SCO_MTU, MAX_DEVICES>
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

    /// Maximum synchronous payload buffered per link (`SCO_MTU`).
    pub const SCO_PAYLOAD_CAPACITY: usize = SCO_MTU;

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
    /// packet larger than [`Self::max_sco_packet`].
    pub const MAX_SCO_PACKET: usize = SCO_MTU;

    /// Maximum inbound controller packet, in octets, including the type octet.
    ///
    /// This is the receive buffer a transport needs for one complete ACL
    /// packet: one type octet, four ACL header octets, and `ACL_MTU` payload.
    /// Events and synchronous packets are smaller.
    pub const MAX_CONTROLLER_PACKET: usize = ACL_MTU + 5;

    /// Creates a stack in the uninitialized state.
    #[must_use]
    pub fn new(config: StackConfig) -> Self {
        let mut l2cap = L2capState::new(config.l2cap_rtx);
        let sdp = SdpState::new(config.sdp);
        let sdp_config_error = sdp.config_error();
        if sdp.server_enabled() {
            let _ = l2cap.register_psm(SDP_PSM, PsmPolicy::accepting(DEFAULT_MTU));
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

    /// Starts the HCI initialization sequence.
    ///
    /// Repeated calls are ignored. The controller is ready when
    /// [`Event::Ready`] is returned from [`Self::poll_event`].
    pub fn init(&mut self, now: Instant) {
        self.now = now;
        if matches!(self.init, InitState::Idle) {
            info!("hci", "initialization started", text("controller reset"));
            self.start_init_stage(InitStage::Reset);
        }
    }

    /// Restarts the HCI initialization sequence after a failed attempt.
    ///
    /// [`Self::init`] ignores repeated calls, so a failed attempt otherwise
    /// leaves the controller uninitialized for the lifetime of the stack, with
    /// a power cycle as the only way out. The sequence is synchronous and
    /// starts with `HCI_Reset`, so running it again is the controller's own
    /// recovery path: the reset discards whatever state the failed attempt left
    /// behind.
    ///
    /// Returns whether initialization was restarted. `false` means the stack is
    /// not in the failed state, so a caller that only wants to recover can use
    /// the return value as a retry gate without tracking the state itself.
    #[must_use]
    pub fn retry_init(&mut self, now: Instant) -> bool {
        if !matches!(self.init, InitState::Failed(_)) {
            return false;
        }

        self.now = now;

        // Drop what the failed attempt left behind: the command whose reply
        // will never arrive, and anything queued behind it.
        self.in_flight = None;
        self.commands.clear();

        // `HCI_Reset` returns the controller to its defaults, so the cached
        // view of it has to be discarded too: a stale ACL buffer count, flow
        // control flag, or command credit would gate traffic on numbers the
        // controller no longer reports. `HciState::new` starts with the single
        // command credit the reset needs.
        self.hci = HciState::new();

        info!("hci", "initialization restarted", text("controller reset"));
        self.start_init_stage(InitStage::Reset);
        true
    }

    // ---- ingress ----

    /// Handles an HCI event.
    ///
    /// Malformed known events return [`Error::Malformed`] and leave protocol
    /// state unchanged. Unknown event codes are ignored.
    pub fn handle_hci_event(&mut self, now: Instant, code: u8, params: &[u8]) -> Result<(), Error> {
        self.now = now;
        trace!("hci", "rx event", |line| {
            line.u8("code", code);
            if crate::hci::event::carries_secret(code) {
                line.text("<redacted>");
            } else {
                line.hex(params);
            }
        });
        let Some(hci_event) = event::parse(code, params)? else {
            return Ok(());
        };

        match hci_event {
            HciEvent::CommandComplete {
                num_hci_command_packets,
                opcode,
                return_params,
            } => self.handle_command_complete(num_hci_command_packets, opcode, return_params),
            HciEvent::CommandStatus {
                status,
                num_hci_command_packets,
                opcode,
            } => self.handle_command_status(status, num_hci_command_packets, opcode),
            HciEvent::NumberOfCompletedPackets { handles } => {
                for (handle, completed) in handles {
                    let mut sco_ready = false;
                    if let Some(link) = self.sco.link_mut(handle) {
                        self.hci.sco_outstanding =
                            self.hci.sco_outstanding.saturating_sub(completed);
                        link.outstanding = link.outstanding.saturating_sub(completed);
                        if !link.credits_reported {
                            link.credits_reported = true;
                            debug!(
                                "hci",
                                "synchronous completions in use",
                                u16("handle", handle.raw())
                            );
                        }
                        sco_ready = true;
                    }

                    if sco_ready {
                        self.push_event(EventMeta::ScoTxReady { handle });
                        continue;
                    }

                    self.hci.acl_outstanding = self.hci.acl_outstanding.saturating_sub(completed);
                    if let Some(connection) = self.gap.connection_mut(handle) {
                        connection.outstanding_acl =
                            connection.outstanding_acl.saturating_sub(completed);
                    } else {
                        self.hci.unknown_completed_packets = self
                            .hci
                            .unknown_completed_packets
                            .saturating_add(u32::from(completed));
                    }
                }
                Ok(())
            }
            HciEvent::HardwareError { code } => {
                self.push_event(EventMeta::HardwareError { code });
                Ok(())
            }
            HciEvent::DataBufferOverflow { link_type } => {
                self.push_event(EventMeta::DataBufferOverflow { link_type });
                Ok(())
            }
            HciEvent::FlushOccurred { handle } => {
                if let Some(connection) = self.gap.connection_mut(handle) {
                    self.hci.acl_outstanding = self
                        .hci
                        .acl_outstanding
                        .saturating_sub(connection.outstanding_acl);
                    connection.outstanding_acl = 0;
                }
                let effects = self.l2cap.flush(handle);
                self.push_l2cap_effects(effects);
                self.push_event(EventMeta::FlushOccurred { handle });
                Ok(())
            }
            HciEvent::InquiryComplete { status } => {
                self.handle_inquiry_complete(status);
                Ok(())
            }
            HciEvent::InquiryResult { results } => {
                for result in results {
                    self.handle_inquiry_result(result);
                }
                Ok(())
            }
            HciEvent::InquiryResultWithRssi { results } => {
                for result in results {
                    self.handle_inquiry_result(result);
                }
                Ok(())
            }
            HciEvent::ExtendedInquiryResult {
                addr,
                page_scan_repetition_mode,
                class_of_device,
                clock_offset,
                rssi,
                eir,
            } => {
                self.handle_extended_inquiry_result(
                    addr,
                    page_scan_repetition_mode,
                    class_of_device,
                    clock_offset,
                    rssi,
                    eir,
                );
                Ok(())
            }
            HciEvent::ConnectionComplete {
                status,
                handle,
                addr,
                link_type,
                encryption_enabled,
            } => {
                self.handle_connection_complete(status, handle, addr, link_type, encryption_enabled)
            }
            HciEvent::SynchronousConnectionComplete {
                status,
                handle,
                addr,
                link_type,
                transmission_interval,
                retransmission_window,
                rx_packet_length,
                tx_packet_length,
                air_mode,
            } => {
                self.handle_synchronous_connection_complete(
                    status,
                    handle,
                    addr,
                    link_type,
                    transmission_interval,
                    retransmission_window,
                    rx_packet_length,
                    tx_packet_length,
                    air_mode,
                );
                Ok(())
            }
            HciEvent::SynchronousConnectionChanged {
                status,
                handle,
                transmission_interval,
                retransmission_window,
                rx_packet_length,
                tx_packet_length,
            } => {
                self.handle_synchronous_connection_changed(
                    status,
                    handle,
                    transmission_interval,
                    retransmission_window,
                    rx_packet_length,
                    tx_packet_length,
                );
                Ok(())
            }
            HciEvent::ConnectionRequest {
                addr,
                class_of_device,
                link_type,
            } => self.handle_connection_request(addr, class_of_device, link_type),
            HciEvent::DisconnectionComplete {
                status,
                handle,
                reason,
            } => self.handle_disconnection_complete(status, handle, reason),
            HciEvent::RemoteNameRequestComplete { status, addr, name } => {
                self.handle_remote_name_complete(status, addr, name);
                Ok(())
            }
            HciEvent::ReadRemoteSupportedFeaturesComplete {
                status,
                handle,
                features,
            } => {
                self.handle_remote_supported_features_complete(status, handle, features);
                Ok(())
            }
            HciEvent::ReadRemoteExtendedFeaturesComplete {
                status,
                handle,
                page_number,
                max_page_number,
                features,
            } => {
                self.handle_remote_extended_features_complete(
                    status,
                    handle,
                    page_number,
                    max_page_number,
                    features,
                );
                Ok(())
            }
            HciEvent::ReadRemoteVersionInformationComplete {
                status,
                handle,
                version,
                manufacturer,
                subversion,
            } => {
                self.handle_remote_version_information_complete(
                    status,
                    handle,
                    version,
                    manufacturer,
                    subversion,
                );
                Ok(())
            }
            HciEvent::RoleChange {
                status,
                addr,
                new_role,
            } => {
                self.handle_role_change(status, addr, new_role);
                Ok(())
            }
            HciEvent::LinkKeyRequest { addr } => {
                self.handle_link_key_request(addr);
                Ok(())
            }
            HciEvent::LinkKeyNotification {
                addr,
                key,
                key_type,
            } => {
                self.handle_link_key_notification(addr, key, key_type);
                Ok(())
            }
            HciEvent::PinCodeRequest { addr } => {
                self.handle_pin_code_request(addr);
                Ok(())
            }
            HciEvent::IoCapabilityRequest { addr } => {
                self.handle_io_capability_request(addr);
                Ok(())
            }
            HciEvent::IoCapabilityResponse {
                addr,
                io_capability,
                oob_data_present,
                authentication_requirements,
            } => {
                self.handle_io_capability_response(
                    addr,
                    io_capability,
                    oob_data_present,
                    authentication_requirements,
                );
                Ok(())
            }
            HciEvent::UserConfirmationRequest {
                addr,
                numeric_value,
            } => {
                self.handle_user_confirmation_request(addr, numeric_value);
                Ok(())
            }
            HciEvent::UserPasskeyRequest { addr } => {
                self.handle_user_passkey_request(addr);
                Ok(())
            }
            HciEvent::UserPasskeyNotification { addr, passkey } => {
                self.push_event(EventMeta::UserPasskeyNotification { addr, passkey });
                Ok(())
            }
            HciEvent::RemoteOobDataRequest { addr } => {
                self.handle_remote_oob_data_request(addr);
                Ok(())
            }
            HciEvent::SimplePairingComplete { status, addr } => {
                self.handle_simple_pairing_complete(status, addr);
                Ok(())
            }
            HciEvent::KeypressNotification { .. } => Ok(()),
            HciEvent::AuthenticationComplete { status, handle } => {
                self.handle_authentication_complete(status, handle);
                Ok(())
            }
            HciEvent::EncryptionChange {
                status,
                handle,
                enabled,
                key_size,
            } => {
                self.handle_encryption_change(status, handle, enabled, key_size);
                Ok(())
            }
        }
    }

    /// Handles an HCI ACL packet.
    ///
    /// The payload is reassembled into an L2CAP PDU and routed to the
    /// signaling channel or to the target connection-oriented channel.
    pub fn handle_acl_data(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        pb: PbFlag,
        data: &[u8],
    ) -> Result<(), Error> {
        self.now = now;
        // The controller handed us one of its ACL buffers. Return it once the
        // packet has been copied into the stack, whether or not the payload is
        // accepted, or the controller stops delivering once the advertised
        // `host_acl_packets` count is exhausted.
        if self.hci.host_flow_control
            && let Some(connection) = self.gap.connection_mut(handle)
        {
            connection.host_completions = connection.host_completions.saturating_add(1);
        }
        if data.len() > ACL_MTU {
            warn!(
                "hci",
                "acl packet too large",
                u16("handle", handle.raw()),
                u16("len", data.len().min(u16::MAX as usize) as u16)
            );
            return Err(Error::BufferTooSmall);
        }
        trace!(
            "hci",
            "rx acl",
            u16("handle", handle.raw()),
            text(if pb.is_first() { "first" } else { "continuing" }),
            hex(data)
        );
        let effects = self.l2cap.receive(handle, pb, data, now)?;
        self.push_l2cap_effects(effects);
        Ok(())
    }

    /// Handles an HCI synchronous data packet.
    ///
    /// `packet_status` is the HCI received packet-status byte. Unknown handles
    /// are ignored and counted in [`Self::sco_protocol_errors`]. If the link's
    /// previous RX packet has not been consumed yet, the new packet is dropped
    /// and reported with [`Event::ScoRxOverrun`].
    pub fn handle_sco_data(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        packet_status: u8,
        data: &[u8],
    ) -> Result<(), Error> {
        self.now = now;
        trace!("hci", "rx sco", |line| {
            line.u16("handle", handle.raw());
            line.u8("status", packet_status);
            line.u16("len", data.len().min(u16::MAX as usize) as u16);
        });
        // As for ACL data, the controller's synchronous buffer is free as soon
        // as the packet is copied into the link.
        if self.hci.host_flow_control
            && let Some(link) = self.sco.link_mut(handle)
        {
            link.host_completions = link.host_completions.saturating_add(1);
        }
        if data.len() > SCO_MTU {
            warn!(
                "hci",
                "sco packet too large",
                u16("handle", handle.raw()),
                u16("len", data.len().min(u16::MAX as usize) as u16)
            );
            self.sco.protocol_errors = self.sco.protocol_errors.saturating_add(1);
            return Err(Error::BufferTooSmall);
        }

        let Some(full) = self
            .sco
            .link(handle)
            .map(|link| link.rx.is_some() || link.rx_queued)
        else {
            warn!(
                "hci",
                "sco data for unknown link",
                u16("handle", handle.raw())
            );
            self.sco.protocol_errors = self.sco.protocol_errors.saturating_add(1);
            return Ok(());
        };

        if full {
            warn!("hci", "sco receive overrun", u16("handle", handle.raw()));
            self.sco.rx_overruns = self.sco.rx_overruns.saturating_add(1);
            self.push_event(EventMeta::ScoRxOverrun { handle });
            return Ok(());
        }

        let len = data.len();
        let mut buffer = Vec::new();
        buffer
            .extend_from_slice(&data[..len])
            .map_err(|_| Error::BufferTooSmall)?;
        if let Some(link) = self.sco.link_mut(handle) {
            link.rx = Some(buffer);
            link.rx_status = packet_status;
            link.rx_queued = true;
        }

        if !self.push_event(EventMeta::ScoData { handle })
            && let Some(link) = self.sco.link_mut(handle)
        {
            link.rx = None;
            link.rx_queued = false;
        }
        Ok(())
    }

    /// Expires all timers that have reached their deadline.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.now = now;

        if let Some(in_flight) = self.in_flight
            && Instant::reached(now, in_flight.deadline)
        {
            warn!("hci", "command timeout", u16("opcode", in_flight.opcode));
            self.in_flight = None;
            self.expire_command(in_flight.context);
        }

        if self.gap.inquiry.active && Instant::reached(now, self.gap.inquiry.deadline) {
            self.gap.inquiry.active = false;
            self.push_event(EventMeta::InquiryComplete {
                status: Status::HOST_TIMEOUT,
            });
            let _ = self.enqueue_command(CommandContext::GapInquiryCancel, Command::InquiryCancel);
        }

        let mut index = 0;
        while index < self.gap.pending_connects.len() {
            if Instant::reached(now, self.gap.pending_connects[index].deadline) {
                let pending = self.gap.pending_connects.swap_remove(index);
                self.push_event(EventMeta::ConnectionFailed {
                    addr: pending.addr,
                    status: Status::HOST_TIMEOUT,
                });
                let _ = self.enqueue_command(
                    CommandContext::GapConnectCancel(pending.addr),
                    Command::CreateConnectionCancel(pending.addr),
                );
            } else {
                index += 1;
            }
        }

        let mut index = 0;
        while index < self.gap.pending_incoming.len() {
            if Instant::reached(now, self.gap.pending_incoming[index].deadline) {
                let pending = self.gap.pending_incoming.swap_remove(index);
                let _ = self.enqueue_command(
                    CommandContext::GapReject(pending.addr),
                    Command::RejectConnectionRequest {
                        addr: pending.addr,
                        reason: Status::CONNECTION_ACCEPT_TIMEOUT_EXCEEDED,
                    },
                );
            } else {
                index += 1;
            }
        }

        if let Some(pending) = self.gap.pending_remote_name
            && Instant::reached(now, pending.deadline)
        {
            self.finish_remote_name(pending.addr, Status::HOST_TIMEOUT);
        }

        self.expire_security_procedures(now);

        let mut index = 0;
        while index < self.sco.pending_setups.len() {
            if Instant::reached(now, self.sco.pending_setups[index].deadline) {
                let pending = self.sco.pending_setups.swap_remove(index);
                self.push_event(EventMeta::ScoConnectionFailed {
                    addr: pending.addr,
                    status: Status::HOST_TIMEOUT,
                });
            } else {
                index += 1;
            }
        }

        let mut index = 0;
        while index < self.sco.pending_incoming.len() {
            if Instant::reached(now, self.sco.pending_incoming[index].deadline) {
                let pending = self.sco.pending_incoming.swap_remove(index);
                let _ = self.enqueue_command(
                    CommandContext::ScoReject { addr: pending.addr },
                    Command::RejectSynchronousConnectionRequest {
                        addr: pending.addr,
                        reason: Status::CONNECTION_ACCEPT_TIMEOUT_EXCEEDED,
                    },
                );
            } else {
                index += 1;
            }
        }

        let effects = self.l2cap.handle_timeout(now);
        self.push_l2cap_effects(effects);

        let sdp_effects = self.sdp.handle_timeout(now);
        self.push_sdp_effects(sdp_effects);
    }

    // ---- egress ----

    /// Returns the next active timer deadline, if any.
    pub fn next_deadline(&self) -> Option<Instant> {
        let mut deadline = self.in_flight.as_ref().map(|in_flight| in_flight.deadline);

        if self.gap.inquiry.active {
            deadline = Self::earlier(deadline, self.gap.inquiry.deadline);
        }
        for pending in &self.gap.pending_connects {
            deadline = Self::earlier(deadline, pending.deadline);
        }
        for pending in &self.gap.pending_incoming {
            deadline = Self::earlier(deadline, pending.deadline);
        }
        if let Some(pending) = self.gap.pending_remote_name {
            deadline = Self::earlier(deadline, pending.deadline);
        }
        if let Some(security_deadline) = self.gap.security_deadline() {
            deadline = Self::earlier(deadline, security_deadline);
        }
        for pending in &self.sco.pending_setups {
            deadline = Self::earlier(deadline, pending.deadline);
        }
        for pending in &self.sco.pending_incoming {
            deadline = Self::earlier(deadline, pending.deadline);
        }
        if let Some(l2cap_deadline) = self.l2cap.next_deadline() {
            deadline = Self::earlier(deadline, l2cap_deadline);
        }
        if let Some(sdp_deadline) = self.sdp.next_deadline() {
            deadline = Self::earlier(deadline, sdp_deadline);
        }

        deadline
    }

    fn earlier(current: Option<Instant>, other: Instant) -> Option<Instant> {
        Some(match current {
            Some(current) => {
                if Instant::reached(other, current) {
                    current
                } else {
                    other
                }
            }
            None => other,
        })
    }

    /// Returns the next HCI command to send, if a command slot and controller
    /// credit are available.
    pub fn poll_command(&mut self) -> Option<Command> {
        // `Host Number Of Completed Packets` generates no completion event, so
        // it bypasses the single in-flight command slot and the command-credit
        // accounting. Return inbound buffers before the controller stalls.
        if let Some(command) = self.take_host_completion() {
            self.trace_command(&command);
            return Some(command);
        }

        if self.in_flight.is_some() || self.hci.command_credits == 0 {
            return None;
        }

        loop {
            let queued = self.commands.pop_front()?;
            if self.command_is_stale(queued.context) {
                continue;
            }

            self.hci.command_credits -= 1;
            self.in_flight = Some(InFlight {
                opcode: queued.command.opcode(),
                context: queued.context,
                deadline: self.now.wrapping_add(self.config.command_timeout),
            });
            self.trace_command(&queued.command);
            return Some(queued.command);
        }
    }

    /// Takes one pending controller-to-host completion into a command.
    ///
    /// One command can carry a count for a single handle, so each link keeps
    /// its own counter and the command drains it.
    fn take_host_completion(&mut self) -> Option<Command> {
        if !self.hci.host_flow_control {
            return None;
        }
        for slot in &mut self.gap.connections {
            let Some(connection) = slot.as_mut() else {
                continue;
            };
            if connection.host_completions != 0 {
                let count = connection.host_completions;
                connection.host_completions = 0;
                return Some(Command::HostNumberOfCompletedPackets {
                    handle: connection.handle,
                    count,
                });
            }
        }
        for link in self.sco.links.iter_mut().flatten() {
            if link.host_completions != 0 {
                let count = link.host_completions;
                link.host_completions = 0;
                return Some(Command::HostNumberOfCompletedPackets {
                    handle: link.handle,
                    count,
                });
            }
        }
        None
    }

    fn trace_command(&self, command: &Command) {
        // Without a logging backend the macro expands to nothing.
        let _ = command;
        trace!("hci", "tx command", |line| {
            line.u16("opcode", command.opcode());
            if command.carries_secret() {
                line.text("<redacted>");
            } else {
                let mut buffer = [0u8; 259];
                if let Ok(len) = command.encode(&mut buffer) {
                    line.hex(&buffer[3..len]);
                }
            }
        });
    }

    fn command_is_stale(&self, context: CommandContext) -> bool {
        match context {
            CommandContext::GapLinkInfo { handle, .. }
            | CommandContext::GapLinkSupervision(handle)
            | CommandContext::GapDisconnect(handle)
            | CommandContext::GapAuthenticate(handle)
            | CommandContext::GapEncrypt { handle, .. } => self.gap.connection(handle).is_none(),
            CommandContext::GapAccept(addr) => !self
                .gap
                .pending_incoming
                .iter()
                .any(|pending| pending.addr == addr),
            CommandContext::ScoSetup { acl_handle } => self.gap.connection(acl_handle).is_none(),
            CommandContext::ScoAccept { addr } => {
                self.sco.pending_incoming_for_addr(addr).is_none()
            }
            CommandContext::ScoDisconnect { handle } => self.sco.link(handle).is_none(),
            _ => false,
        }
    }

    /// Returns the next ACL fragment to send, if controller ACL credit is
    /// available.
    ///
    /// The controller's advertised buffer count is a credit limit only while
    /// host ACL flow control is enabled, because that is what makes the
    /// controller report `NumberOfCompletedPackets` and decrement the
    /// outstanding count. Without it the count would never decrease, so gating
    /// on it would stall transmission after `acl_total_packets` fragments.
    ///
    /// `out` must have room for the next fragment; see
    /// [`Self::max_acl_fragment`]. Raw queued messages are drained first, then
    /// pending L2CAP PDUs. A message larger than `out` is split and subsequent
    /// fragments use [`PbFlag::Continuing`].
    pub fn poll_acl<'a>(&'a mut self, out: &'a mut [u8]) -> Option<AclTx<'a>> {
        if self.hci.acl_flow_control
            && (self.hci.acl_total_packets == 0
                || self.hci.acl_outstanding >= self.hci.acl_total_packets)
        {
            return None;
        }

        let max = self.max_acl_fragment().min(out.len());
        if max == 0 {
            return None;
        }

        #[cfg(feature = "raw-acl")]
        if let Some((handle, pb, len)) = Self::poll_raw_acl(&mut self.acl_tx, out, max) {
            self.note_acl_sent(handle);
            trace!(
                "hci",
                "tx acl",
                u16("handle", handle.raw()),
                text(if pb.is_first() { "first" } else { "continuing" }),
                hex(&out[..len])
            );
            return Some(AclTx {
                handle,
                pb,
                data: &out[..len],
            });
        }

        let tx = self.l2cap.poll_tx(out, max, self.now)?;
        self.note_acl_sent(tx.handle);
        trace!(
            "hci",
            "tx acl",
            u16("handle", tx.handle.raw()),
            text(if tx.pb.is_first() {
                "first"
            } else {
                "continuing"
            }),
            hex(&out[..tx.len])
        );
        if let Some(cid) = tx.completed {
            self.push_event(EventMeta::L2capTxReady { cid });
        }

        Some(AclTx {
            handle: tx.handle,
            pb: tx.pb,
            data: &out[..tx.len],
        })
    }

    #[cfg(feature = "raw-acl")]
    fn poll_raw_acl(
        state: &mut AclTxState<ACL_MTU>,
        out: &mut [u8],
        max: usize,
    ) -> Option<(ConnHandle, PbFlag, usize)> {
        let pending = state.queue.front_mut()?;
        let remaining = pending.data.len() - pending.offset;
        let len = remaining.min(max);
        let pb = if pending.offset == 0 {
            if len == remaining {
                pending.pb
            } else if pending.pb.is_complete() {
                PbFlag::FirstNonFlushable
            } else {
                pending.pb
            }
        } else {
            PbFlag::Continuing
        };
        let handle = pending.handle;

        out[..len].copy_from_slice(&pending.data[pending.offset..pending.offset + len]);
        pending.offset += len;
        if pending.offset == pending.data.len() {
            state.queue.pop_front();
        }

        Some((handle, pb, len))
    }

    fn note_acl_sent(&mut self, handle: ConnHandle) {
        self.hci.acl_outstanding = self.hci.acl_outstanding.saturating_add(1);
        if let Some(connection) = self.gap.connection_mut(handle) {
            connection.outstanding_acl = connection.outstanding_acl.saturating_add(1);
        }
    }

    /// Returns the next application event.
    pub fn poll_event(&mut self) -> Option<Event<'_>> {
        // The previous synchronous packet has been dropped by the caller; its
        // buffer can be reused.
        if let Some(handle) = self.sco_delivered.take()
            && let Some(link) = self.sco.link_mut(handle)
        {
            link.delivered = None;
        }

        if self.pending_payload.is_none() {
            loop {
                let event = self.events.pop_front()?;
                match event {
                    EventMeta::DeviceDiscovered { .. }
                    | EventMeta::RemoteName { .. }
                    | EventMeta::L2capData { .. }
                    | EventMeta::ScoData { .. }
                    | EventMeta::SdpServiceRecord { .. }
                    | EventMeta::SdpRawResponse { .. } => {
                        self.pending_payload = Some(event);
                        break;
                    }
                    event => {
                        if let Some(event) = event.to_event() {
                            debug!("event", crate::log::event_name(&event));
                            return Some(event);
                        }
                    }
                }
            }
        }

        let event = self.pending_payload.take()?;
        let event = self.resolve_payload(event)?;
        debug!("event", crate::log::event_name(&event));
        Some(event)
    }

    fn resolve_payload(&mut self, event: EventMeta) -> Option<Event<'_>> {
        match event {
            EventMeta::DeviceDiscovered { slot } => {
                self.gap.device_info(slot).map(Event::DeviceDiscovered)
            }
            EventMeta::RemoteName { addr } => {
                let (name, raw) = self.gap.remote_name_result.view();
                Some(Event::RemoteName { addr, name, raw })
            }
            EventMeta::L2capData { handle, cid } => {
                if !self.l2cap.has_rx(cid) {
                    return None;
                }
                self.l2cap.clear_rx(cid);
                let data = self.l2cap.rx_data(cid)?;
                Some(Event::L2capData { handle, cid, data })
            }
            EventMeta::ScoData { handle } => {
                let link = self.sco.link_mut(handle)?;
                if !link.rx_queued {
                    return None;
                }
                link.delivered = link.rx.take();
                link.rx_queued = false;
                let packet_status = link.rx_status;
                let data = link.delivered.as_deref()?;
                self.sco_delivered = Some(handle);
                Some(Event::ScoData {
                    handle,
                    packet_status,
                    data,
                })
            }
            EventMeta::SdpServiceRecord {
                handle,
                record_handle,
                offset,
                len,
            } => {
                self.sdp.note_event_resolved(handle);
                let data = self.sdp.attributes(handle, offset, len)?;
                Some(Event::SdpServiceRecord {
                    handle,
                    record_handle,
                    attributes: AttributeList::new(data),
                })
            }
            EventMeta::SdpRawResponse {
                handle,
                offset,
                len,
            } => {
                self.sdp.note_event_resolved(handle);
                let data = self.sdp.attributes(handle, offset, len)?;
                Some(Event::SdpRawResponse { handle, data })
            }
            _ => None,
        }
    }

    /// Returns the current maximum ACL fragment size.
    #[must_use]
    pub fn max_acl_fragment(&self) -> usize {
        let runtime = if self.hci.acl_mtu == 0 {
            ACL_MTU
        } else {
            usize::from(self.hci.acl_mtu)
        };
        runtime.min(ACL_MTU)
    }

    /// Queues one synchronous packet on an established link.
    ///
    /// HCI synchronous packets are not fragmented. The packet must fit in
    /// [`Self::max_sco_packet`]. Returns [`Error::WouldBlock`] when the
    /// per-link TX queue is full; [`Event::ScoTxReady`] reports when space is
    /// available again.
    pub fn sco_send(&mut self, handle: ConnHandle, data: &[u8]) -> Result<(), Error> {
        self.require_ready()?;
        if data.is_empty() {
            return Err(Error::InvalidParameter);
        }
        if data.len() > self.max_sco_packet() {
            return Err(Error::BufferTooSmall);
        }

        let mut packet = Vec::new();
        packet
            .extend_from_slice(data)
            .map_err(|_| Error::BufferTooSmall)?;
        let Some(link) = self.sco.link_mut(handle) else {
            return Err(Error::NotFound);
        };
        if link.disconnecting {
            return Err(Error::WouldBlock);
        }
        link.tx.push_back(packet).map_err(|_| Error::WouldBlock)
    }

    /// Returns the next synchronous packet to send.
    ///
    /// `out` must hold the complete packet; use [`Self::max_sco_packet`] to
    /// size it. Packets are not fragmented.
    ///
    /// Submission follows the controller's synchronous buffer count only once
    /// the controller has reported a completion for the link. Some controllers
    /// accept the synchronous flow-control bit in `Set Controller To Host Flow
    /// Control` but never send `NumberOfCompletedPackets` for SCO/eSCO packets;
    /// gating on their initial count would silence the audio link after a few
    /// packets. Until that first completion, the codec pacing of the profile
    /// facade is the only limit.
    pub fn poll_sco<'a>(&'a mut self, out: &'a mut [u8]) -> Option<ScoTx<'a>> {
        let max = self.max_sco_packet().min(out.len());
        if max == 0 {
            return None;
        }

        let (handle, len) = self.take_pending_sco(out, max)?;
        self.hci.sco_outstanding = self.hci.sco_outstanding.saturating_add(1);
        trace!(
            "hci",
            "tx sco",
            u16("handle", handle.raw()),
            u16("len", len.min(usize::from(u16::MAX)) as u16),
            // Pacing is the profile's job; the timestamp makes the packet rate
            // visible in a trace, which is how a codec-pacing fault is told
            // apart from a payload or link fault.
            u32("us", self.now.as_micros() as u32)
        );
        self.push_event(EventMeta::ScoTxReady { handle });
        Some(ScoTx {
            handle,
            data: &out[..len],
        })
    }

    fn take_pending_sco(&mut self, out: &mut [u8], max: usize) -> Option<(ConnHandle, usize)> {
        let limit = self.hci.sco_total_packets;
        let count = self.sco.links.len();
        if count == 0 {
            return None;
        }
        let start = self.sco.next_link % count;
        for offset in 0..count {
            let index = (start + offset) % count;

            let (handle, len, paced_by_host) = {
                let Some(link) = self.sco.links[index].as_mut() else {
                    continue;
                };
                // The controller's buffer count only applies once it has shown
                // that it accounts for synchronous data.
                if link.credits_reported && limit != 0 && link.outstanding >= limit {
                    continue;
                }
                let Some(packet) = link.tx.front() else {
                    continue;
                };
                let len = packet.len();
                if len > max {
                    continue;
                }
                out[..len].copy_from_slice(packet);
                let handle = link.handle;
                link.tx.pop_front();
                link.outstanding = link.outstanding.saturating_add(1);
                let paced_by_host =
                    !link.credits_reported && limit != 0 && link.outstanding > limit;
                (handle, len, paced_by_host)
            };

            if paced_by_host && !self.hci.sco_missing_completions_logged {
                // The controller announced synchronous buffers but has not
                // reported a single completion for the link. Keep the audio
                // flowing and surface the condition once.
                self.hci.sco_missing_completions_logged = true;
                warn!(
                    "hci",
                    "controller does not report synchronous completions",
                    u16("handle", handle.raw()),
                    u16("limit", limit)
                );
            }

            self.sco.next_link = (index + 1) % count;
            return Some((handle, len));
        }
        None
    }

    /// Returns the current maximum synchronous packet size.
    #[must_use]
    pub fn max_sco_packet(&self) -> usize {
        let runtime = if self.hci.sco_mtu == 0 {
            SCO_MTU
        } else {
            usize::from(self.hci.sco_mtu)
        };
        runtime.min(SCO_MTU)
    }

    // ---- state accessors ----

    /// Returns whether initialization completed successfully.
    #[must_use]
    pub const fn is_initialized(&self) -> bool {
        matches!(self.init, InitState::Complete)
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

    /// Returns whether host ACL flow control is enabled, so the advertised
    /// buffer count is enforced as a credit limit.
    ///
    /// When it is off the controller does not report ACL completions, so
    /// [`Self::poll_acl`] cannot gate on the advertised count without stalling
    /// after it; the host then relies on the link to carry what it queues.
    #[must_use]
    pub const fn acl_flow_control(&self) -> bool {
        self.hci.acl_flow_control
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
    /// known.
    #[must_use]
    pub const fn controller_sco_mtu(&self) -> u8 {
        self.hci.sco_mtu
    }

    /// Returns the number of synchronous packets awaiting a completion event.
    #[must_use]
    pub const fn outstanding_sco_packets(&self) -> u16 {
        self.hci.sco_outstanding
    }

    /// Returns the number of synchronous packets outstanding on one link.
    pub fn outstanding_sco_packets_for(&self, handle: ConnHandle) -> Option<u16> {
        self.sco.link(handle).map(|link| link.outstanding)
    }

    /// Returns a snapshot of an established synchronous link.
    pub fn sco_connection(&self, handle: ConnHandle) -> Option<ScoInfo> {
        self.sco.link(handle).map(ScoLink::info)
    }

    /// Iterates over the established synchronous links.
    pub fn sco_connections(&self) -> impl Iterator<Item = ScoInfo> + '_ {
        self.sco.infos()
    }

    /// Returns whether incoming synchronous connection requests are accepted.
    #[must_use]
    pub const fn sco_acceptance(&self) -> bool {
        self.sco.accept_incoming
    }

    /// Enables or disables acceptance of incoming SCO/eSCO connection requests.
    pub fn set_sco_acceptance(&mut self, enabled: bool) {
        self.sco.accept_incoming = enabled;
    }

    /// Returns the number of malformed or orphaned synchronous packets and
    /// events observed.
    #[must_use]
    pub const fn sco_protocol_errors(&self) -> u32 {
        self.sco.protocol_errors
    }

    /// Returns the number of synchronous packets dropped because the previous
    /// RX packet had not been consumed.
    #[must_use]
    pub const fn sco_rx_overruns(&self) -> u32 {
        self.sco.rx_overruns
    }

    /// Returns the number of completed-packet reports for unknown handles.
    #[must_use]
    pub const fn unknown_completed_packets(&self) -> u32 {
        self.hci.unknown_completed_packets
    }

    /// Returns the local supported LMP features once they have been read.
    #[must_use]
    pub const fn local_features(&self) -> [u8; 8] {
        self.hci.local_features
    }

    /// Returns the stage currently running, or the stage that failed.
    pub const fn init_stage(&self) -> Option<InitStage> {
        match self.init {
            InitState::Running(stage) | InitState::Failed(stage) => Some(stage),
            InitState::Idle | InitState::Complete => None,
        }
    }

    /// Returns the number of events dropped because the event queue was full.
    #[must_use]
    pub const fn events_dropped(&self) -> u32 {
        self.events_dropped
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

    /// Returns an iterator over the bounded device cache.
    pub fn devices(&self) -> impl Iterator<Item = DeviceInfo<'_>> + '_ {
        self.gap.device_infos()
    }

    // ---- GAP requests ----

    fn require_ready(&self) -> Result<(), Error> {
        if self.is_initialized() {
            Ok(())
        } else {
            Err(Error::NotInitialized)
        }
    }

    /// Starts an inquiry.
    ///
    /// Returns [`Error::WouldBlock`] when an inquiry is already active and
    /// [`Error::NoResources`] when the command queue is full.
    pub fn start_inquiry(&mut self, now: Instant, params: InquiryParams) -> Result<(), Error> {
        self.now = now;
        self.require_ready()?;

        if self.gap.inquiry.active {
            return Err(Error::WouldBlock);
        }

        let units = params.duration_units();
        self.enqueue_command(
            CommandContext::GapInquiry,
            Command::Inquiry {
                lap: params.lap.lap(),
                duration: units,
                max_responses: params.max_responses,
            },
        )?;

        let duration = Duration::from_micros(u64::from(units) * 1_280_000);
        self.gap.inquiry = InquiryState {
            active: true,
            deadline: now
                .wrapping_add(duration)
                .wrapping_add(self.config.command_timeout),
        };
        Ok(())
    }

    /// Cancels the active inquiry.
    pub fn cancel_inquiry(&mut self) -> Result<(), Error> {
        self.require_ready()?;
        if !self.gap.inquiry.active {
            return Err(Error::NotFound);
        }

        self.enqueue_command(CommandContext::GapInquiryCancel, Command::InquiryCancel)
    }

    /// Starts an outbound ACL connection to `addr`.
    pub fn connect(&mut self, now: Instant, addr: BdAddr) -> Result<(), Error> {
        self.now = now;
        self.require_ready()?;

        if self.bd_addr() == Some(addr) {
            return Err(Error::InvalidParameter);
        }
        if self.gap.connection_by_addr(addr).is_some()
            || self
                .gap
                .pending_connects
                .iter()
                .any(|pending| pending.addr == addr)
        {
            return Err(Error::WouldBlock);
        }
        if self.gap.connection_count() + self.gap.pending_connects.len() >= MAX_CONNECTIONS
            || self.gap.pending_connects.is_full()
        {
            return Err(Error::NoResources);
        }

        let (page_scan_repetition_mode, clock_offset) = self.gap.page_scan_info(addr);
        self.enqueue_command(
            CommandContext::GapConnect(addr),
            Command::CreateConnection {
                addr,
                packet_type: 0xcc18,
                page_scan_repetition_mode,
                clock_offset,
                allow_role_switch: self.config.allow_role_switch,
            },
        )?;

        // Capacity was checked above.
        let _ = self.gap.pending_connects.push(PendingConnect {
            addr,
            deadline: now.wrapping_add(self.config.connect_timeout),
        });
        Ok(())
    }

    /// Cancels an outbound connection attempt.
    ///
    /// A late `Connection Complete` for the address is still handled; if the
    /// controller establishes the link, `Event::Connected` is emitted.
    pub fn cancel_connect(&mut self, addr: BdAddr) -> Result<(), Error> {
        self.require_ready()?;
        if !self
            .gap
            .pending_connects
            .iter()
            .any(|pending| pending.addr == addr)
        {
            return Err(Error::NotFound);
        }

        self.enqueue_command(
            CommandContext::GapConnectCancel(addr),
            Command::CreateConnectionCancel(addr),
        )?;
        let _ = self.gap.take_pending_connect(addr);
        Ok(())
    }

    /// Accepts a pending incoming connection request with the requested local
    /// role.
    pub fn accept_connection(&mut self, addr: BdAddr, role: Role) -> Result<(), Error> {
        self.require_ready()?;
        let Some(index) = self
            .gap
            .pending_incoming
            .iter()
            .position(|pending| pending.addr == addr)
        else {
            return Err(Error::NotFound);
        };

        self.enqueue_command(
            CommandContext::GapAccept(addr),
            Command::AcceptConnectionRequest { addr, role },
        )?;

        let deadline = self
            .now
            .wrapping_add(self.timeout_from_slots(self.config.connection_accept_timeout));
        let pending = &mut self.gap.pending_incoming[index];
        pending.role = Some(role);
        pending.deadline = deadline;
        Ok(())
    }

    /// Rejects a pending incoming connection request.
    pub fn reject_connection(&mut self, addr: BdAddr, reason: RejectReason) -> Result<(), Error> {
        self.require_ready()?;
        let Some(index) = self
            .gap
            .pending_incoming
            .iter()
            .position(|pending| pending.addr == addr)
        else {
            return Err(Error::NotFound);
        };

        self.enqueue_command(
            CommandContext::GapReject(addr),
            Command::RejectConnectionRequest { addr, reason },
        )?;
        let _ = self.gap.pending_incoming.swap_remove(index);
        Ok(())
    }

    /// Disconnects an established ACL link.
    pub fn disconnect(
        &mut self,
        handle: ConnHandle,
        reason: DisconnectReason,
    ) -> Result<(), Error> {
        self.require_ready()?;
        let Some(connection) = self.gap.connection(handle) else {
            return Err(Error::NotFound);
        };
        if connection.disconnecting {
            return Err(Error::WouldBlock);
        }

        self.enqueue_command(
            CommandContext::GapDisconnect(handle),
            Command::Disconnect { handle, reason },
        )?;
        if let Some(connection) = self.gap.connection_mut(handle) {
            connection.disconnecting = true;
        }
        Ok(())
    }

    /// Sets up a synchronous link on an established ACL connection.
    ///
    /// The outcome is reported through [`Event::ScoConnected`] or
    /// [`Event::ScoConnectionFailed`]. Only one synchronous link per ACL
    /// connection is supported.
    pub fn setup_sco(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        params: ScoParams,
    ) -> Result<(), Error> {
        self.now = now;
        self.require_ready()?;
        let Some(addr) = self
            .gap
            .connection(handle)
            .map(|connection| connection.addr)
        else {
            return Err(Error::NotFound);
        };
        if params.esco.is_some() && params.link_type != ScoLinkType::Esco {
            return Err(Error::InvalidParameter);
        }
        if self.sco.link_for_acl(handle).is_some()
            || self.sco.pending_setup_for_acl(handle).is_some()
        {
            return Err(Error::WouldBlock);
        }
        if !self.sco.has_free_slot() || self.sco.pending_setups.is_full() {
            return Err(Error::NoResources);
        }

        self.enqueue_command(
            CommandContext::ScoSetup { acl_handle: handle },
            Self::sco_setup_command(handle, params),
        )?;
        let _ = self.sco.pending_setups.push(PendingScoSetup {
            acl_handle: handle,
            addr,
            params,
            deadline: now.wrapping_add(self.config.connect_timeout),
        });
        Ok(())
    }

    /// Accepts an incoming synchronous connection request for an ACL link.
    pub fn accept_sco(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        params: ScoParams,
    ) -> Result<(), Error> {
        self.now = now;
        self.require_ready()?;
        let Some(index) = self.sco.pending_incoming_for_acl(handle) else {
            return Err(Error::NotFound);
        };
        if params.esco.is_some() && params.link_type != ScoLinkType::Esco {
            return Err(Error::InvalidParameter);
        }

        let addr = self.sco.pending_incoming[index].addr;
        self.enqueue_command(
            CommandContext::ScoAccept { addr },
            Self::sco_accept_command(addr, params),
        )?;

        let deadline = self
            .now
            .wrapping_add(self.timeout_from_slots(self.config.connection_accept_timeout));
        let pending = &mut self.sco.pending_incoming[index];
        pending.params = Some(params);
        pending.deadline = deadline;
        Ok(())
    }

    /// Rejects an incoming synchronous connection request for an ACL link.
    pub fn reject_sco(&mut self, handle: ConnHandle, reason: Status) -> Result<(), Error> {
        self.require_ready()?;
        let Some(index) = self.sco.pending_incoming_for_acl(handle) else {
            return Err(Error::NotFound);
        };
        let addr = self.sco.pending_incoming[index].addr;
        self.enqueue_command(
            CommandContext::ScoReject { addr },
            Command::RejectSynchronousConnectionRequest { addr, reason },
        )?;
        let _ = self.sco.pending_incoming.swap_remove(index);
        Ok(())
    }

    /// Disconnects an established synchronous link.
    pub fn disconnect_sco(&mut self, handle: ConnHandle) -> Result<(), Error> {
        self.require_ready()?;
        let Some(link) = self.sco.link(handle) else {
            return Err(Error::NotFound);
        };
        if link.disconnecting {
            return Err(Error::WouldBlock);
        }

        self.enqueue_command(
            CommandContext::ScoDisconnect { handle },
            Command::Disconnect {
                handle,
                reason: Status::CONNECTION_TERMINATED_BY_LOCAL_HOST,
            },
        )?;
        if let Some(link) = self.sco.link_mut(handle) {
            link.disconnecting = true;
        }
        Ok(())
    }

    fn sco_setup_command(handle: ConnHandle, params: ScoParams) -> Command {
        if params.esco.is_some() {
            Command::EnhancedSetupSynchronousConnection { handle, params }
        } else {
            Command::SetupSynchronousConnection {
                handle,
                transmit_bandwidth: DEFAULT_SCO_BANDWIDTH,
                receive_bandwidth: DEFAULT_SCO_BANDWIDTH,
                max_latency: params.max_latency,
                voice_setting: params.voice_setting,
                retransmission_effort: params.retransmission_effort,
                packet_type: params.packet_type,
            }
        }
    }

    fn sco_accept_command(addr: BdAddr, params: ScoParams) -> Command {
        if params.esco.is_some() {
            Command::EnhancedAcceptSynchronousConnectionRequest { addr, params }
        } else {
            Command::AcceptSynchronousConnectionRequest {
                addr,
                transmit_bandwidth: DEFAULT_SCO_BANDWIDTH,
                receive_bandwidth: DEFAULT_SCO_BANDWIDTH,
                max_latency: params.max_latency,
                voice_setting: params.voice_setting,
                retransmission_effort: params.retransmission_effort,
                packet_type: params.packet_type,
            }
        }
    }

    /// Requests the remote device name.
    pub fn remote_name(&mut self, now: Instant, addr: BdAddr) -> Result<(), Error> {
        self.now = now;
        self.require_ready()?;

        if self.gap.pending_remote_name.is_some() || self.remote_name_event_pending() {
            return Err(Error::WouldBlock);
        }

        let (page_scan_repetition_mode, clock_offset) = self.gap.page_scan_info(addr);
        self.enqueue_command(
            CommandContext::GapRemoteName(addr),
            Command::RemoteNameRequest {
                addr,
                page_scan_repetition_mode,
                clock_offset,
            },
        )?;

        self.gap.pending_remote_name = Some(PendingRemoteName {
            addr,
            deadline: now.wrapping_add(self.timeout_from_slots(self.config.page_timeout)),
        });
        Ok(())
    }

    /// Cancels an outstanding remote name request.
    pub fn cancel_remote_name(&mut self, addr: BdAddr) -> Result<(), Error> {
        self.require_ready()?;
        let Some(pending) = self.gap.pending_remote_name else {
            return Err(Error::NotFound);
        };
        if pending.addr != addr {
            return Err(Error::NotFound);
        }

        self.enqueue_command(
            CommandContext::GapRemoteNameCancel(addr),
            Command::RemoteNameRequestCancel(addr),
        )?;
        self.gap.pending_remote_name = None;
        Ok(())
    }

    // ---- local configuration ----

    /// Updates the local device name and queues `Write Local Name`.
    pub fn set_local_name(&mut self, name: &str) -> Result<(), Error> {
        self.require_ready()?;
        if name.len() > 248 {
            return Err(Error::InvalidParameter);
        }

        let mut value = String::new();
        value.push_str(name).map_err(|_| Error::InvalidParameter)?;
        self.enqueue_command(
            CommandContext::GapConfig(ConfigKind::LocalName),
            Command::WriteLocalName(value.clone()),
        )?;
        self.config.local_name = value;
        Ok(())
    }

    /// Updates the local Class of Device and queues `Write Class Of Device`.
    pub fn set_class_of_device(&mut self, class_of_device: ClassOfDevice) -> Result<(), Error> {
        self.require_ready()?;
        self.enqueue_command(
            CommandContext::GapConfig(ConfigKind::ClassOfDevice),
            Command::WriteClassOfDevice(class_of_device),
        )?;
        self.config.class_of_device = class_of_device;
        Ok(())
    }

    /// Returns the configured local Extended Inquiry Response.
    pub const fn eir(&self) -> Option<&EirAdvertisement> {
        self.config.eir.as_ref()
    }

    /// Returns the security configuration.
    ///
    /// This is the single source of truth for the local IO capability, used
    /// both by the automatic reply path and by
    /// [`crate::SecurityManager`] when it answers on the application's behalf.
    #[must_use]
    pub const fn security_config(&self) -> &SecurityConfig {
        &self.config.security
    }

    /// Updates the local Extended Inquiry Response and queues
    /// `Write Extended Inquiry Response`.
    ///
    /// Local EIR advertisement is optional; SDP discovery remains the supported
    /// service-discovery path when the controller does not support the command.
    pub fn set_eir(&mut self, eir: EirAdvertisement) -> Result<(), Error> {
        self.require_ready()?;
        let mut data = [0u8; MAX_EIR_LEN];
        let bytes = eir.as_bytes();
        data[..bytes.len()].copy_from_slice(bytes);
        self.enqueue_command(
            CommandContext::GapConfig(ConfigKind::ExtendedInquiryResponse),
            Command::WriteExtendedInquiryResponse {
                fec_required: eir.fec_required(),
                data,
            },
        )?;
        self.config.eir = Some(eir);
        Ok(())
    }

    /// Updates the scan enable setting and queues `Write Scan Enable`.
    pub fn set_scan_enable(&mut self, scan_enable: ScanEnable) -> Result<(), Error> {
        self.require_ready()?;
        self.enqueue_command(
            CommandContext::GapConfig(ConfigKind::ScanEnable),
            Command::WriteScanEnable(scan_enable),
        )?;
        self.config.scan_enable = scan_enable;
        Ok(())
    }

    /// Enables or disables general discoverability.
    pub fn set_discoverable(&mut self, discoverable: bool) -> Result<(), Error> {
        self.set_scan_enable(self.config.scan_enable.with_inquiry_scan(discoverable))
    }

    /// Enables or disables connectability (page scan).
    pub fn set_connectable(&mut self, connectable: bool) -> Result<(), Error> {
        self.set_scan_enable(self.config.scan_enable.with_page_scan(connectable))
    }

    /// Updates the page timeout and queues `Write Page Timeout`.
    pub fn set_page_timeout(&mut self, timeout: u16) -> Result<(), Error> {
        self.require_ready()?;
        self.enqueue_command(
            CommandContext::GapConfig(ConfigKind::PageTimeout),
            Command::WritePageTimeout(timeout),
        )?;
        self.config.page_timeout = timeout;
        Ok(())
    }

    /// Updates the connection accept timeout and queues
    /// `Write Connection Accept Timeout`.
    pub fn set_connection_accept_timeout(&mut self, timeout: u16) -> Result<(), Error> {
        self.require_ready()?;
        self.enqueue_command(
            CommandContext::GapConfig(ConfigKind::ConnectionAcceptTimeout),
            Command::WriteConnectionAcceptTimeout(timeout),
        )?;
        self.config.connection_accept_timeout = timeout;
        Ok(())
    }

    /// Sets the link supervision timeout of an established ACL link and queues
    /// `Write Link Supervision Timeout`.
    ///
    /// `timeout` is in 0.625 ms units and must be non-zero. The controller
    /// terminates the link when it has not heard from the peer for that long,
    /// which is the only way to make a dead link go away when the peer vanished
    /// without a `Disconnection Complete`.
    ///
    /// This applies to the given link only. Set
    /// [`StackConfig::link_supervision_timeout`] to apply a timeout to every new
    /// ACL link. Failure to apply the command is not reported; the link stays
    /// usable with the controller's previous value.
    pub fn set_link_supervision_timeout(
        &mut self,
        handle: ConnHandle,
        timeout: u16,
    ) -> Result<(), Error> {
        self.require_ready()?;
        if timeout == 0 {
            return Err(Error::InvalidParameter);
        }
        if self.gap.connection(handle).is_none() {
            return Err(Error::NotFound);
        }
        self.enqueue_command(
            CommandContext::GapLinkSupervision(handle),
            Command::WriteLinkSupervisionTimeout { handle, timeout },
        )
    }

    /// Updates the voice setting used for synchronous links and queues
    /// `Write Voice Setting`.
    pub fn set_voice_setting(&mut self, voice_setting: VoiceSetting) -> Result<(), Error> {
        self.require_ready()?;
        self.enqueue_command(
            CommandContext::GapConfig(ConfigKind::VoiceSetting),
            Command::WriteVoiceSetting(voice_setting),
        )?;
        self.config.voice_setting = Some(voice_setting);
        Ok(())
    }

    // ---- security requests ----

    /// Requests authentication of an established link.
    ///
    /// The result is reported through [`Event::AuthenticationComplete`].
    pub fn authenticate(&mut self, now: Instant, handle: ConnHandle) -> Result<(), Error> {
        self.now = now;
        self.require_ready()?;
        let Some(connection) = self.gap.connection(handle) else {
            return Err(Error::NotFound);
        };
        if connection.security_procedure.is_some() {
            return Err(Error::WouldBlock);
        }

        self.enqueue_command(
            CommandContext::GapAuthenticate(handle),
            Command::AuthenticationRequested(handle),
        )?;
        if let Some(connection) = self.gap.connection_mut(handle) {
            connection.security_procedure = Some(SecurityProcedure::Authenticate {
                deadline: now.wrapping_add(self.config.security_timeout),
            });
        }
        Ok(())
    }

    /// Enables or disables link encryption.
    ///
    /// The outcome is reported through [`Event::EncryptionChanged`].
    pub fn encrypt(&mut self, now: Instant, handle: ConnHandle, enable: bool) -> Result<(), Error> {
        self.now = now;
        self.require_ready()?;
        let Some(connection) = self.gap.connection(handle) else {
            return Err(Error::NotFound);
        };
        if connection.security_procedure.is_some() {
            return Err(Error::WouldBlock);
        }

        self.enqueue_command(
            CommandContext::GapEncrypt { handle, enable },
            Command::SetConnectionEncryption { handle, enable },
        )?;
        if let Some(connection) = self.gap.connection_mut(handle) {
            connection.security_procedure = Some(SecurityProcedure::Encrypt {
                enable,
                deadline: now.wrapping_add(self.config.security_timeout),
            });
        }
        Ok(())
    }

    /// Replies to [`Event::IoCapabilityRequest`].
    pub fn reply_io_capability(&mut self, addr: BdAddr, caps: IoCapabilities) -> Result<(), Error> {
        self.require_ready()?;
        self.ensure_security_request(addr, SecurityRequestKind::IoCapability)?;

        self.enqueue_command(
            CommandContext::GapSecurity,
            Command::IoCapabilityRequestReply {
                addr,
                io_capability: caps,
                oob_data_present: self.config.security.oob_data_present,
                authentication_requirements: self.config.security.authentication_requirements,
            },
        )?;
        let _ = self
            .gap
            .take_security_request(addr, SecurityRequestKind::IoCapability);
        Ok(())
    }

    /// Accepts or rejects [`Event::UserConfirmationRequest`].
    pub fn reply_user_confirmation(&mut self, addr: BdAddr, accept: bool) -> Result<(), Error> {
        self.require_ready()?;
        self.ensure_security_request(addr, SecurityRequestKind::UserConfirmation)?;

        let command = if accept {
            Command::UserConfirmationRequestReply(addr)
        } else {
            Command::UserConfirmationRequestNegativeReply(addr)
        };
        self.enqueue_command(CommandContext::GapSecurity, command)?;
        let _ = self
            .gap
            .take_security_request(addr, SecurityRequestKind::UserConfirmation);
        Ok(())
    }

    /// Replies to [`Event::UserPasskeyRequest`].
    pub fn reply_passkey(&mut self, addr: BdAddr, passkey: u32) -> Result<(), Error> {
        self.require_ready()?;
        if passkey > 999_999 {
            return Err(Error::InvalidParameter);
        }
        self.ensure_security_request(addr, SecurityRequestKind::UserPasskey)?;

        self.enqueue_command(
            CommandContext::GapSecurity,
            Command::UserPasskeyRequestReply { addr, passkey },
        )?;
        let _ = self
            .gap
            .take_security_request(addr, SecurityRequestKind::UserPasskey);
        Ok(())
    }

    /// Replies to [`Event::PinCodeRequest`] with a legacy PIN code.
    pub fn reply_pin(&mut self, addr: BdAddr, pin: &[u8]) -> Result<(), Error> {
        self.require_ready()?;
        let pin = PinCode::new(pin)?;
        self.ensure_security_request(addr, SecurityRequestKind::PinCode)?;

        self.enqueue_command(
            CommandContext::GapSecurity,
            Command::PinCodeRequestReply { addr, pin },
        )?;
        let _ = self
            .gap
            .take_security_request(addr, SecurityRequestKind::PinCode);
        Ok(())
    }

    /// Replies to [`Event::LinkKeyRequest`] with an application-owned key.
    pub fn reply_link_key(&mut self, addr: BdAddr, key: &LinkKey) -> Result<(), Error> {
        self.require_ready()?;
        self.ensure_security_request(addr, SecurityRequestKind::LinkKey)?;

        self.enqueue_command(
            CommandContext::GapSecurity,
            Command::LinkKeyRequestReply { addr, key: *key },
        )?;
        let _ = self
            .gap
            .take_security_request(addr, SecurityRequestKind::LinkKey);
        Ok(())
    }

    /// Rejects the outstanding security request for `addr`.
    ///
    /// `reason` is used by the IO capability negative reply; the other negative
    /// replies carry no reason parameter. This also rejects a pairing prompt
    /// held for [`Event::PairingRequest`].
    pub fn reject_pairing(&mut self, addr: BdAddr, reason: Status) -> Result<(), Error> {
        self.require_ready()?;
        if let Some(pending) = self.gap.take_pending_pairing(addr) {
            let command = negative_security_reply(pending.kind, addr, reason);
            self.enqueue_command(CommandContext::GapSecurity, command)?;
            return Ok(());
        }
        let request = self
            .gap
            .pending_security
            .iter()
            .find(|pending| pending.addr == addr)
            .copied()
            .ok_or(Error::NotFound)?;

        let command = negative_security_reply(request.kind, addr, reason);
        self.enqueue_command(CommandContext::GapSecurity, command)?;
        let _ = self.gap.take_any_security_request(addr);
        Ok(())
    }

    /// Accepts a pairing request reported as [`Event::PairingRequest`].
    ///
    /// Marks the link as authorized and releases the held controller prompt, so
    /// the normal prompt sequence (IO capability, confirmation, and so on)
    /// continues. Calling this with no held prompt still authorizes the link.
    pub fn accept_pairing(&mut self, addr: BdAddr) -> Result<(), Error> {
        self.require_ready()?;
        if let Some(connection) = self.gap.connection_mut_by_addr(addr) {
            connection.pairing_authorized = true;
        }
        if let Some(pending) = self.gap.take_pending_pairing(addr) {
            info!(
                "security",
                "pairing authorized",
                text("addr"),
                hex(&addr.octets())
            );
            self.emit_security_prompt(pending.kind, addr);
        }
        Ok(())
    }

    fn ensure_security_request(
        &self,
        addr: BdAddr,
        kind: SecurityRequestKind,
    ) -> Result<(), Error> {
        if self.gap.security_request(addr, kind).is_some() {
            Ok(())
        } else if self
            .gap
            .pending_security
            .iter()
            .any(|pending| pending.addr == addr)
        {
            Err(Error::UnexpectedEvent)
        } else {
            Err(Error::NotFound)
        }
    }

    // ---- L2CAP requests ----

    /// Registers or updates a PSM policy.
    ///
    /// PSMs are 16-bit values with the least-significant bit set. Registering
    /// an existing PSM replaces its policy.
    pub fn register_psm(&mut self, psm: u16, policy: PsmPolicy) -> Result<(), Error> {
        self.require_ready()?;
        self.l2cap.register_psm(psm, policy)
    }

    /// Opens an outbound L2CAP channel to `psm` on an established ACL link.
    ///
    /// Multiple channels may target the same PSM on the same connection; each
    /// one negotiates its own mode and parameters.
    pub fn l2cap_connect(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        psm: u16,
    ) -> Result<ChannelId, Error> {
        let params = self.l2cap.default_params(psm);
        self.l2cap_connect_with_params(now, handle, psm, params)
    }

    /// Opens an outbound L2CAP channel with explicit channel parameters.
    ///
    /// Use this method to request Enhanced Retransmission Mode, a specific MTU,
    /// a flush timeout, or a non-default ERTM parameter set. The PSM policy is
    /// still consulted for security requirements.
    pub fn l2cap_connect_with_params(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        psm: u16,
        params: L2capChannelParams,
    ) -> Result<ChannelId, Error> {
        self.now = now;
        self.require_ready()?;

        let requirements = self
            .l2cap
            .psm_security(psm)
            .unwrap_or(SecurityRequirements::NONE);
        let security = self
            .l2cap
            .connection_security(handle)
            .ok_or(Error::NotFound)?;
        if !requirements.is_satisfied_by(security) {
            self.push_event(EventMeta::SecurityRequired {
                handle,
                psm,
                requirements,
            });
            return Err(Error::InsufficientSecurity);
        }

        self.l2cap.connect_with(handle, psm, params, now)
    }

    /// Accepts an inbound channel request signalled by
    /// [`Event::L2capChannelRequest`].
    pub fn l2cap_accept(&mut self, cid: ChannelId) -> Result<(), Error> {
        self.require_ready()?;
        let effects = self.l2cap.accept(cid, self.now)?;
        self.push_l2cap_effects(effects);
        Ok(())
    }

    /// Accepts an inbound channel request with explicit channel parameters.
    ///
    /// The requested mode must be included in the PSM policy's
    /// [`crate::PsmPolicy::accept_modes`].
    pub fn l2cap_accept_with_params(
        &mut self,
        cid: ChannelId,
        params: L2capChannelParams,
    ) -> Result<(), Error> {
        self.require_ready()?;
        let effects = self.l2cap.accept_with(cid, params, self.now)?;
        self.push_l2cap_effects(effects);
        Ok(())
    }

    /// Rejects an inbound channel request.
    pub fn l2cap_reject(&mut self, cid: ChannelId, result: ConnectionResult) -> Result<(), Error> {
        self.require_ready()?;
        let effects = self.l2cap.reject(cid, result, self.now)?;
        self.push_l2cap_effects(effects);
        Ok(())
    }

    /// Queues an SDU on an open channel.
    ///
    /// Returns [`Error::WouldBlock`] while the previous SDU is still being
    /// segmented (Basic mode) or acknowledged (ERTM).
    /// [`Event::L2capTxReady`] reports that the buffer is free again.
    pub fn l2cap_send(&mut self, cid: ChannelId, data: &[u8]) -> Result<(), Error> {
        self.require_ready()?;
        self.l2cap.send(cid, data)
    }

    /// Closes a channel.
    ///
    /// Open channels send a Disconnection Request; channels that have not
    /// completed configuration are closed locally.
    pub fn l2cap_disconnect(&mut self, cid: ChannelId) -> Result<(), Error> {
        self.require_ready()?;
        let effects = self.l2cap.disconnect(cid, self.now)?;
        self.push_l2cap_effects(effects);
        Ok(())
    }

    /// Returns a snapshot of a channel, including its negotiated mode and ERTM
    /// parameters.
    pub fn l2cap_channel(&self, cid: ChannelId) -> Option<ChannelInfo> {
        self.l2cap.channel(cid)
    }

    /// Iterates over the current L2CAP channels.
    pub fn l2cap_channels(&self) -> impl Iterator<Item = ChannelInfo> + '_ {
        self.l2cap.channels()
    }

    /// Returns the number of malformed or out-of-sequence L2CAP PDUs observed.
    #[must_use]
    pub const fn l2cap_protocol_errors(&self) -> u32 {
        self.l2cap.protocol_errors()
    }

    /// Returns the ERTM reliability counters for `cid`.
    pub fn l2cap_ertm_counters(&self, cid: ChannelId) -> Option<ErtmCounters> {
        self.l2cap.ertm_counters(cid)
    }

    /// Returns ERTM reliability counters accumulated across all channels,
    /// including channels that have been torn down.
    #[must_use]
    pub fn l2cap_ertm_totals(&self) -> ErtmCounters {
        self.l2cap.ertm_totals()
    }

    // ---- SDP requests ----

    /// Opens the SDP L2CAP channel to `handle`.
    ///
    /// The channel is reported as [`Event::L2capChannelOpened`] and SDP
    /// requests may be issued once it is open.
    pub fn sdp_connect(&mut self, now: Instant, handle: ConnHandle) -> Result<(), Error> {
        self.now = now;
        self.require_ready()?;
        if self.sdp.has_client(handle) {
            return Err(Error::WouldBlock);
        }
        let cid = self.l2cap.connect(handle, SDP_PSM, now)?;
        if let Err(error) = self.sdp.start_connect(handle, cid) {
            if let Ok(effects) = self.l2cap.disconnect(cid, now) {
                self.push_l2cap_effects(effects);
            }
            return Err(error);
        }
        Ok(())
    }

    /// Issues a service search request.
    pub fn sdp_search(
        &mut self,
        handle: ConnHandle,
        pattern: &[Uuid],
        max_records: u16,
    ) -> Result<(), Error> {
        self.require_ready()?;
        let cid = self
            .sdp
            .prepare_search(handle, pattern, max_records, self.now)?;
        let length = self.sdp.tx_scratch().len();
        let result = self.l2cap.send(cid, &self.sdp.tx_scratch()[..length]);
        if result.is_err() {
            self.sdp.abort_request(handle);
        }
        result
    }

    /// Issues a service attribute request.
    pub fn sdp_get_attributes(
        &mut self,
        handle: ConnHandle,
        record_handle: u32,
        attributes: &[AttributeRange],
        max_bytes: u16,
    ) -> Result<(), Error> {
        self.require_ready()?;
        let cid = self.sdp.prepare_get_attributes(
            handle,
            record_handle,
            attributes,
            max_bytes,
            self.now,
        )?;
        let length = self.sdp.tx_scratch().len();
        let result = self.l2cap.send(cid, &self.sdp.tx_scratch()[..length]);
        if result.is_err() {
            self.sdp.abort_request(handle);
        }
        result
    }

    /// Issues a combined service search and attribute request.
    pub fn sdp_search_attributes(
        &mut self,
        handle: ConnHandle,
        pattern: &[Uuid],
        attributes: &[AttributeRange],
        max_bytes: u16,
    ) -> Result<(), Error> {
        self.require_ready()?;
        let cid = self
            .sdp
            .prepare_search_attributes(handle, pattern, attributes, max_bytes, self.now)?;
        let length = self.sdp.tx_scratch().len();
        let result = self.l2cap.send(cid, &self.sdp.tx_scratch()[..length]);
        if result.is_err() {
            self.sdp.abort_request(handle);
        }
        result
    }

    /// Continues an SDP transaction after [`Event::SdpMore`].
    pub fn sdp_continue(&mut self, handle: ConnHandle) -> Result<(), Error> {
        self.require_ready()?;
        let cid = match self.sdp.prepare_continue(handle, self.now) {
            Ok(cid) => cid,
            Err(Error::Timeout) => {
                self.push_event(EventMeta::SdpError {
                    handle,
                    error: SdpError::Timeout,
                });
                return Err(Error::Timeout);
            }
            Err(error) => return Err(error),
        };
        let length = self.sdp.tx_scratch().len();
        let result = self.l2cap.send(cid, &self.sdp.tx_scratch()[..length]);
        if result.is_err() {
            self.sdp.abort_request(handle);
        }
        result
    }

    /// Closes the SDP channel for `handle`.
    pub fn sdp_disconnect(&mut self, handle: ConnHandle) -> Result<(), Error> {
        self.require_ready()?;
        let cid = self.sdp.client_cid(handle).ok_or(Error::NotFound)?;
        let effects = self.l2cap.disconnect(cid, self.now)?;
        self.push_l2cap_effects(effects);
        Ok(())
    }

    /// Sends a raw SDP PDU and reports the response with
    /// [`Event::SdpRawResponse`].
    pub fn sdp_send_raw_pdu(&mut self, handle: ConnHandle, pdu: &[u8]) -> Result<(), Error> {
        self.require_ready()?;
        let cid = self.sdp.prepare_raw(handle, pdu, self.now)?;
        let length = self.sdp.tx_scratch().len();
        let result = self.l2cap.send(cid, &self.sdp.tx_scratch()[..length]);
        if result.is_err() {
            self.sdp.abort_request(handle);
        }
        result
    }

    /// Returns the number of malformed SDP requests observed by the server.
    #[must_use]
    pub const fn sdp_protocol_errors(&self) -> u32 {
        self.sdp.protocol_errors()
    }

    /// Returns the most recent raw SDP response PDU received for `handle`.
    ///
    /// The bytes include a response that failed to parse, which makes this a
    /// diagnostic aid when a peer sends an unexpected encoding. The slice is
    /// cleared when the next response arrives or the SDP channel closes, and
    /// it is `None` when the connection has no SDP client.
    pub fn sdp_last_response(&self, handle: ConnHandle) -> Option<&[u8]> {
        self.sdp.client_response(handle)
    }

    /// Returns the SDP server configuration error, if the static database is
    /// invalid.
    pub const fn sdp_config_error(&self) -> Option<SdpError> {
        self.sdp.config_error()
    }

    // ---- internals ----

    fn push_l2cap_effects(&mut self, effects: L2capEffects) {
        for effect in effects {
            match effect {
                L2capEvent::Data { handle, cid } => {
                    if self.sdp.client_for_cid(cid).is_some() {
                        let now = self.now;
                        let sdp_effects = match self.l2cap.rx_data(cid) {
                            Some(data) => self.sdp.client_receive(handle, cid, data, now),
                            None => crate::collections::Vec::new(),
                        };
                        self.l2cap.mark_rx_consumed(cid);
                        self.push_sdp_effects(sdp_effects);
                        continue;
                    }

                    if self.sdp.server_enabled()
                        && self
                            .l2cap
                            .channel(cid)
                            .is_some_and(|info| info.psm == SDP_PSM)
                    {
                        let remote_mtu = self
                            .l2cap
                            .channel(cid)
                            .and_then(|info| info.remote_mtu)
                            .unwrap_or(DEFAULT_MTU);
                        let length = match self.l2cap.rx_data(cid) {
                            Some(data) => self.sdp.server_receive(handle, cid, data, remote_mtu),
                            None => None,
                        };
                        self.l2cap.mark_rx_consumed(cid);
                        if let Some(length) = length.filter(|length| *length > 0) {
                            let _ = self.l2cap.send(cid, &self.sdp.tx_scratch()[..length]);
                        }
                        continue;
                    }

                    let meta = EventMeta::L2capData { handle, cid };
                    if !self.push_event(meta) {
                        self.l2cap.mark_rx_consumed(cid);
                    }
                }
                L2capEvent::ChannelOpened {
                    handle,
                    cid,
                    psm,
                    mtu,
                    direction,
                } => {
                    if psm == SDP_PSM {
                        self.sdp.on_channel_opened(handle, cid);
                    }
                    let _ = self.push_event(EventMeta::L2capChannelOpened {
                        handle,
                        cid,
                        psm,
                        mtu,
                        direction,
                    });
                }
                L2capEvent::ChannelClosed {
                    handle,
                    cid,
                    reason,
                } => {
                    let sdp_effects = self.sdp.on_channel_closed(handle, cid);
                    self.push_sdp_effects(sdp_effects);
                    let _ = self.push_event(EventMeta::L2capChannelClosed {
                        handle,
                        cid,
                        reason,
                    });
                }
                L2capEvent::ChannelRequest { handle, cid, psm } => {
                    let _ = self.push_event(EventMeta::L2capChannelRequest { handle, cid, psm });
                }
                L2capEvent::TxReady { cid } => {
                    let _ = self.push_event(EventMeta::L2capTxReady { cid });
                }
                L2capEvent::RxOverrun { handle, cid } => {
                    let _ = self.push_event(EventMeta::RxOverrun { handle, cid });
                }
                L2capEvent::ErtmFlush {
                    handle,
                    cid,
                    first_seq,
                    last_seq,
                } => {
                    let _ = self.push_event(EventMeta::L2capFlush {
                        handle,
                        cid,
                        first_seq,
                        last_seq,
                    });
                }
                L2capEvent::SecurityRequired {
                    handle,
                    psm,
                    requirements,
                } => {
                    let _ = self.push_event(EventMeta::SecurityRequired {
                        handle,
                        psm,
                        requirements,
                    });
                }
            }
        }
    }

    fn push_sdp_effects(&mut self, effects: crate::collections::Vec<ClientEvent, SDP_EFFECTS>) {
        for effect in effects {
            match effect {
                ClientEvent::ServiceRecord {
                    handle,
                    record_handle,
                    offset,
                    len,
                } => {
                    let enqueued = self.push_event(EventMeta::SdpServiceRecord {
                        handle,
                        record_handle,
                        offset,
                        len,
                    });
                    if enqueued {
                        self.sdp.note_event_enqueued(handle);
                    }
                }
                ClientEvent::Complete {
                    handle,
                    total_records,
                } => {
                    let _ = self.push_event(EventMeta::SdpComplete {
                        handle,
                        total_records,
                    });
                }
                ClientEvent::More { handle } => {
                    let _ = self.push_event(EventMeta::SdpMore { handle });
                }
                ClientEvent::Error { handle, error } => {
                    let _ = self.push_event(EventMeta::SdpError { handle, error });
                }
                ClientEvent::Raw {
                    handle,
                    offset,
                    len,
                } => {
                    let enqueued = self.push_event(EventMeta::SdpRawResponse {
                        handle,
                        offset,
                        len,
                    });
                    if enqueued {
                        self.sdp.note_event_enqueued(handle);
                    }
                }
            }
        }
    }

    fn enqueue_command(&mut self, context: CommandContext, command: Command) -> Result<(), Error> {
        self.commands
            .push_back(QueuedCommand { context, command })
            .map_err(|_| Error::NoResources)
    }

    /// Queues a raw ACL payload for transmission.
    ///
    /// Only available with the `raw-acl` feature. This is a low-level escape
    /// hatch for adapters and tests; higher-level code should normally use the
    /// L2CAP or profile APIs. The payload is split according to
    /// [`Self::max_acl_fragment`] when polled.
    #[cfg(feature = "raw-acl")]
    pub fn queue_acl(&mut self, handle: ConnHandle, pb: PbFlag, data: &[u8]) -> Result<(), Error> {
        if data.len() > ACL_MTU {
            return Err(Error::BufferTooSmall);
        }

        let mut payload = Vec::new();
        payload
            .extend_from_slice(data)
            .map_err(|_| Error::BufferTooSmall)?;
        self.acl_tx
            .queue
            .push_back(PendingAcl {
                handle,
                pb,
                data: payload,
                offset: 0,
            })
            .map_err(|_| Error::NoResources)
    }

    fn push_event(&mut self, event: EventMeta) -> bool {
        if self.events.push_back(event).is_err() {
            self.events_dropped = self.events_dropped.saturating_add(1);
            false
        } else {
            true
        }
    }

    /// Returns a bitmask of device-cache slots referenced by unconsumed
    /// events. Such slots must not be evicted.
    fn pinned_device_slots(&self) -> u32 {
        let mut mask = 0u32;
        if let Some(EventMeta::DeviceDiscovered { slot }) = self.pending_payload
            && slot < 32
        {
            mask |= 1 << slot;
        }
        for event in &self.events {
            if let EventMeta::DeviceDiscovered { slot } = event
                && *slot < 32
            {
                mask |= 1 << *slot;
            }
        }
        mask
    }

    fn remote_name_event_pending(&self) -> bool {
        matches!(self.pending_payload, Some(EventMeta::RemoteName { .. }))
            || self
                .events
                .iter()
                .any(|event| matches!(event, EventMeta::RemoteName { .. }))
    }

    /// Converts a baseband timeout in 0.625 ms slots to a host safety deadline
    /// with the command timeout as margin.
    fn timeout_from_slots(&self, slots: u16) -> Duration {
        Duration::from_micros(u64::from(slots) * 625 + self.config.command_timeout.as_micros())
    }

    // ---- GAP event handling ----

    fn handle_inquiry_complete(&mut self, status: Status) {
        if !self.gap.inquiry.active {
            // A late completion after a cancel or timeout is ignored.
            return;
        }

        self.gap.inquiry.active = false;
        self.push_event(EventMeta::InquiryComplete { status });
    }

    fn handle_inquiry_result(&mut self, result: InquiryResult) {
        let pinned = self.pinned_device_slots();
        let Some(slot) = self
            .gap
            .find_or_insert_device(result.addr, self.now, pinned)
        else {
            return;
        };

        if let Some(entry) = self.gap.devices[slot].as_mut() {
            entry.class_of_device = result.class_of_device;
            entry.page_scan_repetition_mode = result.page_scan_repetition_mode;
            entry.clock_offset = result.clock_offset;
            if let Some(rssi) = result.rssi {
                entry.rssi = Some(rssi);
            }
            entry.last_seen = self.now;
        }

        self.push_event(EventMeta::DeviceDiscovered { slot });
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_extended_inquiry_result(
        &mut self,
        addr: BdAddr,
        page_scan_repetition_mode: u8,
        class_of_device: ClassOfDevice,
        clock_offset: u16,
        rssi: i8,
        eir: &[u8],
    ) {
        let pinned = self.pinned_device_slots();
        let Some(slot) = self.gap.find_or_insert_device(addr, self.now, pinned) else {
            return;
        };

        let local_name = Eir::new(eir).local_name();
        if let Some(entry) = self.gap.devices[slot].as_mut() {
            entry.class_of_device = class_of_device;
            entry.page_scan_repetition_mode = page_scan_repetition_mode;
            entry.clock_offset = clock_offset;
            entry.rssi = Some(rssi);
            entry.last_seen = self.now;

            entry.eir.clear();
            let len = eir.len().min(MAX_EIR_LEN);
            let _ = entry.eir.extend_from_slice(&eir[..len]);

            if let Some(name) = local_name {
                entry.set_name(name);
            }
        }

        self.push_event(EventMeta::DeviceDiscovered { slot });
    }

    fn handle_connection_request(
        &mut self,
        addr: BdAddr,
        class_of_device: ClassOfDevice,
        link_type: u8,
    ) -> Result<(), Error> {
        if link_type == SCO_LINK_TYPE || link_type == ESCO_LINK_TYPE {
            return self.handle_sco_connection_request(addr, link_type);
        }

        if link_type != ACL_LINK_TYPE {
            let _ = self.enqueue_command(
                CommandContext::GapReject(addr),
                Command::RejectConnectionRequest {
                    addr,
                    reason: Status::UNSUPPORTED_FEATURE,
                },
            );
            return Ok(());
        }

        let reserved = self.gap.connection_count()
            + self.gap.pending_incoming.len()
            + self.gap.pending_connects.len();
        if !self.config.scan_enable.page_scan() || reserved >= MAX_CONNECTIONS {
            let _ = self.enqueue_command(
                CommandContext::GapReject(addr),
                Command::RejectConnectionRequest {
                    addr,
                    reason: Status::CONNECTION_REJECTED_LIMITED_RESOURCES,
                },
            );
            return Ok(());
        }

        if self
            .gap
            .pending_incoming
            .iter()
            .any(|pending| pending.addr == addr)
        {
            return Ok(());
        }

        let pending = PendingIncoming {
            addr,
            class_of_device,
            role: None,
            deadline: self
                .now
                .wrapping_add(self.timeout_from_slots(self.config.connection_accept_timeout)),
        };
        if self.gap.pending_incoming.push(pending).is_err() {
            let _ = self.enqueue_command(
                CommandContext::GapReject(addr),
                Command::RejectConnectionRequest {
                    addr,
                    reason: Status::CONNECTION_REJECTED_LIMITED_RESOURCES,
                },
            );
            return Ok(());
        }
        debug!("gap", "inbound link request", |line| {
            line.text(if self.config.auto_accept_connections {
                "auto-accepted"
            } else {
                "forwarded to application"
            });
        });

        if self.config.auto_accept_connections {
            let role = self.config.accept_role;
            if self
                .enqueue_command(
                    CommandContext::GapAccept(addr),
                    Command::AcceptConnectionRequest { addr, role },
                )
                .is_ok()
            {
                let deadline = self
                    .now
                    .wrapping_add(self.timeout_from_slots(self.config.connection_accept_timeout));
                if let Some(pending) = self
                    .gap
                    .pending_incoming
                    .iter_mut()
                    .find(|pending| pending.addr == addr)
                {
                    pending.role = Some(role);
                    pending.deadline = deadline;
                }
            } else {
                let _ = self.gap.take_pending_incoming(addr);
                let _ = self.enqueue_command(
                    CommandContext::GapReject(addr),
                    Command::RejectConnectionRequest {
                        addr,
                        reason: Status::CONNECTION_REJECTED_LIMITED_RESOURCES,
                    },
                );
            }
        } else {
            self.push_event(EventMeta::ConnectionRequest {
                addr,
                class_of_device,
            });
        }

        Ok(())
    }

    fn handle_sco_connection_request(&mut self, addr: BdAddr, link_type: u8) -> Result<(), Error> {
        let Some(link_type) = ScoLinkType::from_hci(link_type) else {
            let _ = self.enqueue_command(
                CommandContext::ScoReject { addr },
                Command::RejectSynchronousConnectionRequest {
                    addr,
                    reason: Status::UNSUPPORTED_FEATURE,
                },
            );
            return Ok(());
        };

        let Some(acl_handle) = self
            .gap
            .connection_by_addr(addr)
            .map(|connection| connection.handle)
        else {
            let _ = self.enqueue_command(
                CommandContext::ScoReject { addr },
                Command::RejectSynchronousConnectionRequest {
                    addr,
                    reason: Status::CONNECTION_REJECTED_LIMITED_RESOURCES,
                },
            );
            return Ok(());
        };

        let occupied = !self.sco.accept_incoming
            || self.sco.link_for_acl(acl_handle).is_some()
            || self.sco.pending_setup_for_acl(acl_handle).is_some()
            || self.sco.pending_incoming_for_addr(addr).is_some()
            || !self.sco.has_free_slot()
            || self.sco.pending_incoming.is_full();
        if occupied {
            let reason = if self.sco.accept_incoming {
                Status::CONNECTION_REJECTED_LIMITED_RESOURCES
            } else {
                Status::UNSUPPORTED_FEATURE
            };
            let _ = self.enqueue_command(
                CommandContext::ScoReject { addr },
                Command::RejectSynchronousConnectionRequest { addr, reason },
            );
            return Ok(());
        }

        let _ = self.sco.pending_incoming.push(PendingScoIncoming {
            acl_handle,
            addr,
            link_type,
            params: None,
            deadline: self
                .now
                .wrapping_add(self.timeout_from_slots(self.config.connection_accept_timeout)),
        });
        self.push_event(EventMeta::ScoConnectionRequest { addr, link_type });
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_synchronous_connection_complete(
        &mut self,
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
        let setup_index = self
            .sco
            .pending_setups
            .iter()
            .position(|pending| pending.addr == addr);
        let incoming_index = self.sco.pending_incoming_for_addr(addr);

        if !status.is_success() {
            let found = if let Some(index) = setup_index {
                let _ = self.sco.pending_setups.swap_remove(index);
                true
            } else if let Some(index) = incoming_index {
                let _ = self.sco.pending_incoming.swap_remove(index);
                true
            } else {
                false
            };
            if found {
                self.push_event(EventMeta::ScoConnectionFailed { addr, status });
            }
            return;
        }

        let (acl_handle, params) = if let Some(index) = setup_index {
            let pending = self.sco.pending_setups.swap_remove(index);
            (pending.acl_handle, pending.params)
        } else if let Some(index) = incoming_index {
            let pending = self.sco.pending_incoming.swap_remove(index);
            let params = pending.params.unwrap_or(ScoParams {
                link_type: pending.link_type,
                packet_type: match pending.link_type {
                    ScoLinkType::Sco => ScoParams::SCO_PACKET_HV3,
                    ScoLinkType::Esco => ScoParams::ESCO_PACKET_EV3,
                },
                voice_setting: VoiceSetting::CVSD,
                max_latency: 0xffff,
                retransmission_effort: 0x00,
                esco: None,
            });
            (pending.acl_handle, params)
        } else {
            // No request is outstanding; the controller established an
            // unexpected link. Tear it down without exposing it.
            self.sco.protocol_errors = self.sco.protocol_errors.saturating_add(1);
            let _ = self.enqueue_command(
                CommandContext::ScoDisconnectRaw(handle),
                Command::Disconnect {
                    handle,
                    reason: Status::CONNECTION_REJECTED_LIMITED_RESOURCES,
                },
            );
            return;
        };

        let Some(link_type) = ScoLinkType::from_hci(link_type) else {
            self.push_event(EventMeta::ScoConnectionFailed {
                addr,
                status: Status::UNSUPPORTED_FEATURE,
            });
            let _ = self.enqueue_command(
                CommandContext::ScoDisconnectRaw(handle),
                Command::Disconnect {
                    handle,
                    reason: Status::UNSUPPORTED_FEATURE,
                },
            );
            return;
        };

        if self.sco.link(handle).is_some() || self.sco.link_for_acl(acl_handle).is_some() {
            let _ = self.enqueue_command(
                CommandContext::ScoDisconnectRaw(handle),
                Command::Disconnect {
                    handle,
                    reason: Status::CONNECTION_REJECTED_LIMITED_RESOURCES,
                },
            );
            self.push_event(EventMeta::ScoConnectionFailed {
                addr,
                status: Status::CONNECTION_REJECTED_LIMITED_RESOURCES,
            });
            return;
        }

        let link = ScoLink {
            handle,
            acl_handle,
            addr,
            link_type,
            params,
            transmission_interval,
            retransmission_window,
            rx_packet_length,
            tx_packet_length,
            air_mode,
            outstanding: 0,
            credits_reported: false,
            host_completions: 0,
            disconnecting: false,
            tx: Deque::new(),
            rx: None,
            delivered: None,
            rx_status: 0,
            rx_queued: false,
        };

        if self.sco.insert(link).is_none() {
            let _ = self.enqueue_command(
                CommandContext::ScoDisconnectRaw(handle),
                Command::Disconnect {
                    handle,
                    reason: Status::MEMORY_CAPACITY_EXCEEDED,
                },
            );
            self.push_event(EventMeta::ScoConnectionFailed {
                addr,
                status: Status::MEMORY_CAPACITY_EXCEEDED,
            });
            return;
        }

        self.push_event(EventMeta::ScoConnected {
            handle,
            acl_handle,
            addr,
            link_type,
        });
        self.push_event(EventMeta::ScoTxReady { handle });
    }

    fn handle_synchronous_connection_changed(
        &mut self,
        status: Status,
        handle: ConnHandle,
        transmission_interval: u8,
        retransmission_window: u8,
        rx_packet_length: u16,
        tx_packet_length: u16,
    ) {
        if !status.is_success() {
            return;
        }
        let Some(link) = self.sco.link_mut(handle) else {
            self.sco.protocol_errors = self.sco.protocol_errors.saturating_add(1);
            return;
        };
        link.transmission_interval = transmission_interval;
        link.retransmission_window = retransmission_window;
        link.rx_packet_length = rx_packet_length;
        link.tx_packet_length = tx_packet_length;
        self.push_event(EventMeta::ScoConnectionChanged {
            handle,
            transmission_interval,
            retransmission_window,
            rx_packet_length,
            tx_packet_length,
        });
    }

    fn handle_connection_complete(
        &mut self,
        status: Status,
        handle: ConnHandle,
        addr: BdAddr,
        link_type: u8,
        encryption_enabled: bool,
    ) -> Result<(), Error> {
        if link_type == SCO_LINK_TYPE || link_type == ESCO_LINK_TYPE {
            // Some controllers report synchronous links through the generic
            // Connection Complete event. Route them to the synchronous path only
            // when a synchronous procedure is outstanding; otherwise treat the
            // link as unexpected and fail any ACL procedure for the address.
            let sco_pending = self
                .sco
                .pending_setups
                .iter()
                .any(|pending| pending.addr == addr)
                || self
                    .sco
                    .pending_incoming
                    .iter()
                    .any(|pending| pending.addr == addr);
            if sco_pending {
                self.handle_synchronous_connection_complete(
                    status, handle, addr, link_type, 0, 0, 0, 0, 0,
                );
                return Ok(());
            }
        }

        let pending_incoming = self.gap.take_pending_incoming(addr);
        let pending_connect = self.gap.take_pending_connect(addr);

        if !status.is_success() {
            warn!(
                "gap",
                "connection failed",
                text("addr"),
                hex(&addr.octets()),
                u8("status", status.raw())
            );
            if pending_incoming.is_some() || pending_connect.is_some() {
                self.push_event(EventMeta::ConnectionFailed { addr, status });
            }
            return Ok(());
        }

        if link_type != ACL_LINK_TYPE {
            if pending_incoming.is_some() || pending_connect.is_some() {
                self.push_event(EventMeta::ConnectionFailed {
                    addr,
                    status: Status::UNSUPPORTED_FEATURE,
                });
            }
            let _ = self.enqueue_command(
                CommandContext::GapDisconnectRaw(handle),
                Command::Disconnect {
                    handle,
                    reason: Status::UNSUPPORTED_FEATURE,
                },
            );
            return Ok(());
        }

        let role = pending_incoming
            .and_then(|pending| pending.role)
            .unwrap_or(Role::Central);

        if self.gap.connection_count() >= MAX_CONNECTIONS {
            let _ = self.enqueue_command(
                CommandContext::GapDisconnectRaw(handle),
                Command::Disconnect {
                    handle,
                    reason: Status::MEMORY_CAPACITY_EXCEEDED,
                },
            );
            self.push_event(EventMeta::ConnectionFailed {
                addr,
                status: Status::MEMORY_CAPACITY_EXCEEDED,
            });
            return Ok(());
        }

        if self.gap.connection_by_addr(addr).is_some() || self.gap.connection(handle).is_some() {
            let _ = self.enqueue_command(
                CommandContext::GapDisconnectRaw(handle),
                Command::Disconnect {
                    handle,
                    reason: Status::CONNECTION_REJECTED_LIMITED_RESOURCES,
                },
            );
            return Ok(());
        }

        let security = SecurityState {
            encrypted: encryption_enabled,
            key_size: if encryption_enabled { 16 } else { 0 },
            ..SecurityState::NONE
        };
        let connection = Connection {
            handle,
            addr,
            role,
            encryption_enabled,
            security,
            security_procedure: None,
            pairing_authorized: false,
            remote_io_capability: None,
            remote_oob_data_present: 0,
            remote_authentication_requirements: 0,
            features: None,
            extended_features: [None; 2],
            max_feature_page: 0,
            version: None,
            link_info: Some(LinkInfoStage::Features),
            disconnecting: false,
            outstanding_acl: 0,
            host_completions: 0,
        };

        if self.gap.insert_connection(connection).is_none() {
            let _ = self.enqueue_command(
                CommandContext::GapDisconnectRaw(handle),
                Command::Disconnect {
                    handle,
                    reason: Status::MEMORY_CAPACITY_EXCEEDED,
                },
            );
            self.push_event(EventMeta::ConnectionFailed {
                addr,
                status: Status::MEMORY_CAPACITY_EXCEEDED,
            });
            return Ok(());
        }

        if self.l2cap.add_connection(handle).is_err() {
            let _ = self.gap.remove_connection(handle);
            let _ = self.enqueue_command(
                CommandContext::GapDisconnectRaw(handle),
                Command::Disconnect {
                    handle,
                    reason: Status::MEMORY_CAPACITY_EXCEEDED,
                },
            );
            self.push_event(EventMeta::ConnectionFailed {
                addr,
                status: Status::MEMORY_CAPACITY_EXCEEDED,
            });
            return Ok(());
        }

        self.l2cap.set_security(handle, security);
        info!(
            "gap",
            "link connected",
            u16("handle", handle.raw()),
            text("addr"),
            hex(&addr.octets())
        );
        self.push_event(EventMeta::Connected { handle, addr, role });
        if let Some(timeout) = self
            .config
            .link_supervision_timeout
            .filter(|timeout| *timeout != 0)
        {
            let _ = self.enqueue_command(
                CommandContext::GapLinkSupervision(handle),
                Command::WriteLinkSupervisionTimeout { handle, timeout },
            );
        }
        self.queue_link_info(handle, LinkInfoStage::Features);
        Ok(())
    }

    fn handle_disconnection_complete(
        &mut self,
        status: Status,
        handle: ConnHandle,
        reason: Status,
    ) -> Result<(), Error> {
        if self.gap.connection(handle).is_some() {
            if status.is_success() {
                self.drop_lost_link(handle, reason);
            } else if let Some(connection) = self.gap.connection_mut(handle) {
                // The link is still up; allow the application to retry.
                connection.disconnecting = false;
            }
            return Ok(());
        }

        if self.sco.link(handle).is_some() {
            if status.is_success() {
                if self.sco.remove(handle).is_some() {
                    info!(
                        "sco",
                        "link disconnected",
                        u16("handle", handle.raw()),
                        u8("reason", reason.raw())
                    );
                    self.push_event(EventMeta::ScoDisconnected { handle, reason });
                }
            } else if let Some(link) = self.sco.link_mut(handle) {
                link.disconnecting = false;
            }
        }
        Ok(())
    }

    /// Tears down the local state for an ACL link the controller no longer has.
    ///
    /// A peer can disappear without the controller reporting
    /// `Disconnection Complete`; a later `Disconnect` for the dead link then
    /// answers `Unknown Connection Identifier`. The host has to drop its own
    /// state in that case, otherwise it keeps a phantom connection and
    /// [`Self::connect`] reports `WouldBlock` for that address forever.
    fn drop_lost_link(&mut self, handle: ConnHandle, reason: Status) {
        let effects = self.l2cap.remove_connection(handle, reason);
        self.push_l2cap_effects(effects);

        if let Some(link) = self.sco.remove_for_acl(handle) {
            self.push_event(EventMeta::ScoDisconnected {
                handle: link.handle,
                reason,
            });
        }
        self.fail_pending_sco_for_acl(handle, reason);

        if let Some(connection) = self.gap.remove_connection(handle) {
            self.gap.remove_security_requests(connection.addr);
            info!(
                "gap",
                "link lost",
                u16("handle", handle.raw()),
                text("addr"),
                hex(&connection.addr.octets()),
                u8("reason", reason.raw())
            );
            self.push_event(EventMeta::Disconnected {
                handle,
                addr: connection.addr,
                reason,
            });
        }
    }

    fn fail_pending_sco_for_acl(&mut self, acl_handle: ConnHandle, status: Status) {
        let mut index = 0;
        while index < self.sco.pending_setups.len() {
            if self.sco.pending_setups[index].acl_handle == acl_handle {
                let pending = self.sco.pending_setups.swap_remove(index);
                self.push_event(EventMeta::ScoConnectionFailed {
                    addr: pending.addr,
                    status,
                });
            } else {
                index += 1;
            }
        }

        let mut index = 0;
        while index < self.sco.pending_incoming.len() {
            if self.sco.pending_incoming[index].acl_handle == acl_handle {
                let pending = self.sco.pending_incoming.swap_remove(index);
                self.push_event(EventMeta::ScoConnectionFailed {
                    addr: pending.addr,
                    status,
                });
            } else {
                index += 1;
            }
        }
    }

    fn handle_remote_name_complete(&mut self, status: Status, addr: BdAddr, name: &[u8]) {
        let Some(pending) = self.gap.pending_remote_name else {
            return;
        };
        if pending.addr != addr {
            return;
        }

        self.gap.pending_remote_name = None;

        if status.is_success() {
            self.gap.remote_name_result.set(name);

            let pinned = self.pinned_device_slots();
            if let Some(slot) = self.gap.find_or_insert_device(addr, self.now, pinned)
                && let Some(entry) = self.gap.devices[slot].as_mut()
            {
                entry.set_name(name);
                entry.last_seen = self.now;
            }
        } else {
            self.gap.remote_name_result.clear();
        }

        self.push_event(EventMeta::RemoteName { addr });
    }

    fn finish_remote_name(&mut self, addr: BdAddr, status: Status) {
        let Some(pending) = self.gap.pending_remote_name else {
            return;
        };
        if pending.addr != addr {
            return;
        }

        self.gap.pending_remote_name = None;
        self.gap.remote_name_result.clear();
        self.push_event(EventMeta::RemoteName { addr });

        // Only a host timeout leaves the controller-side procedure running.
        if status == Status::HOST_TIMEOUT {
            let _ = self.enqueue_command(
                CommandContext::GapRemoteNameCancel(addr),
                Command::RemoteNameRequestCancel(addr),
            );
        }
    }

    fn handle_remote_supported_features_complete(
        &mut self,
        status: Status,
        handle: ConnHandle,
        features: [u8; 8],
    ) {
        let Some(connection) = self.gap.connection_mut(handle) else {
            return;
        };
        if connection.link_info != Some(LinkInfoStage::Features) {
            return;
        }
        if status.is_success() {
            connection.features = Some(features);
        }

        self.advance_link_info(handle, LinkInfoStage::Features, status.is_success());
    }

    fn handle_remote_extended_features_complete(
        &mut self,
        status: Status,
        handle: ConnHandle,
        page_number: u8,
        max_page_number: u8,
        features: [u8; 8],
    ) {
        let success = status.is_success();
        {
            let Some(connection) = self.gap.connection_mut(handle) else {
                return;
            };
            if connection.link_info != Some(LinkInfoStage::ExtendedFeatures { page: page_number }) {
                return;
            }
            if success {
                connection.max_feature_page = max_page_number;
                if let Some(slot) = connection
                    .extended_features
                    .get_mut(usize::from(page_number))
                {
                    *slot = Some(features);
                }
            }
        }

        self.advance_link_info(
            handle,
            LinkInfoStage::ExtendedFeatures { page: page_number },
            success,
        );
    }

    fn handle_remote_version_information_complete(
        &mut self,
        status: Status,
        handle: ConnHandle,
        version: u8,
        manufacturer: u16,
        subversion: u16,
    ) {
        let success = status.is_success();
        {
            let Some(connection) = self.gap.connection_mut(handle) else {
                return;
            };
            if connection.link_info != Some(LinkInfoStage::Version) {
                return;
            }
            if success {
                connection.version = Some(RemoteVersion {
                    lmp_version: version,
                    manufacturer,
                    lmp_subversion: subversion,
                });
            }
        }

        self.advance_link_info(handle, LinkInfoStage::Version, success);
    }

    fn advance_link_info(&mut self, handle: ConnHandle, stage: LinkInfoStage, success: bool) {
        let next = {
            let Some(connection) = self.gap.connection_mut(handle) else {
                return;
            };
            if connection.link_info != Some(stage) {
                return;
            }

            let next = match stage {
                LinkInfoStage::Features => {
                    if success {
                        Some(LinkInfoStage::ExtendedFeatures { page: 0 })
                    } else {
                        Some(LinkInfoStage::Version)
                    }
                }
                LinkInfoStage::ExtendedFeatures { page } => {
                    if success && page == 0 && connection.max_feature_page >= 1 {
                        Some(LinkInfoStage::ExtendedFeatures { page: 1 })
                    } else {
                        Some(LinkInfoStage::Version)
                    }
                }
                LinkInfoStage::Version => None,
            };

            connection.link_info = next;
            next
        };

        if let Some(next) = next {
            self.queue_link_info(handle, next);
        }
    }

    fn queue_link_info(&mut self, handle: ConnHandle, stage: LinkInfoStage) {
        let command = match stage {
            LinkInfoStage::Features => Command::ReadRemoteSupportedFeatures(handle),
            LinkInfoStage::ExtendedFeatures { page } => Command::ReadRemoteExtendedFeatures {
                handle,
                page_number: page,
            },
            LinkInfoStage::Version => Command::ReadRemoteVersionInformation(handle),
        };

        if self
            .enqueue_command(CommandContext::GapLinkInfo { handle, stage }, command)
            .is_err()
            && let Some(connection) = self.gap.connection_mut(handle)
        {
            connection.link_info = None;
        }
    }

    fn handle_role_change(&mut self, status: Status, addr: BdAddr, new_role: Role) {
        if !status.is_success() {
            return;
        }
        if let Some(connection) = self.gap.connection_mut_by_addr(addr) {
            connection.role = new_role;
        }
    }

    // ---- security event handling ----

    fn handle_link_key_request(&mut self, addr: BdAddr) {
        info!(
            "security",
            "link key requested",
            text("addr"),
            hex(&addr.octets())
        );
        self.gap.push_security_request(PendingSecurityRequest {
            addr,
            kind: SecurityRequestKind::LinkKey,
        });
        self.push_event(EventMeta::LinkKeyRequest { addr });
    }

    fn handle_pin_code_request(&mut self, addr: BdAddr) {
        if self.gate_pairing(addr, SecurityRequestKind::PinCode) {
            return;
        }
        self.emit_pin_code_request(addr);
    }

    fn emit_pin_code_request(&mut self, addr: BdAddr) {
        info!(
            "security",
            "pin code requested",
            text("addr"),
            hex(&addr.octets())
        );
        self.gap.push_security_request(PendingSecurityRequest {
            addr,
            kind: SecurityRequestKind::PinCode,
        });
        self.push_event(EventMeta::PinCodeRequest { addr });
    }

    fn handle_io_capability_request(&mut self, addr: BdAddr) {
        if self.gate_pairing(addr, SecurityRequestKind::IoCapability) {
            return;
        }
        self.emit_io_capability_request(addr);
    }

    fn emit_io_capability_request(&mut self, addr: BdAddr) {
        if self.config.security.auto_reply_io_capability {
            let command = Command::IoCapabilityRequestReply {
                addr,
                io_capability: self.config.security.io_capability,
                oob_data_present: self.config.security.oob_data_present,
                authentication_requirements: self.config.security.authentication_requirements,
            };
            if self
                .enqueue_command(CommandContext::GapSecurity, command)
                .is_ok()
            {
                debug!(
                    "security",
                    "io capability auto reply",
                    text("addr"),
                    hex(&addr.octets()),
                    u8("capability", self.config.security.io_capability.to_hci())
                );
                return;
            }
        }

        self.gap.push_security_request(PendingSecurityRequest {
            addr,
            kind: SecurityRequestKind::IoCapability,
        });
        self.push_event(EventMeta::IoCapabilityRequest { addr });
    }

    /// Holds a pairing prompt for the application, returning whether it was
    /// gated.
    ///
    /// Only the first prompt of a pairing attempt is gated: once
    /// [`Self::accept_pairing`] authorizes the link, the remaining prompts are
    /// answered through the normal sequence.
    fn gate_pairing(&mut self, addr: BdAddr, kind: SecurityRequestKind) -> bool {
        if self.config.security.pairing_authorization != PairingAuthorization::AppDecision {
            return false;
        }
        if self
            .gap
            .connection_by_addr(addr)
            .is_some_and(|connection| connection.pairing_authorized)
        {
            return false;
        }
        info!(
            "security",
            "pairing authorization requested",
            text("addr"),
            hex(&addr.octets())
        );
        self.gap.push_pending_pairing(PendingPairing { addr, kind });
        self.push_event(EventMeta::PairingRequest { addr });
        true
    }

    /// Releases the pairing prompt held for `addr` after an application
    /// acceptance.
    fn emit_security_prompt(&mut self, kind: SecurityRequestKind, addr: BdAddr) {
        match kind {
            SecurityRequestKind::PinCode => self.emit_pin_code_request(addr),
            SecurityRequestKind::IoCapability => self.emit_io_capability_request(addr),
            SecurityRequestKind::UserPasskey => self.emit_user_passkey_request(addr),
            _ => {}
        }
    }

    fn handle_io_capability_response(
        &mut self,
        addr: BdAddr,
        io_capability: u8,
        oob_data_present: u8,
        authentication_requirements: u8,
    ) {
        if let Some(connection) = self.gap.connection_mut_by_addr(addr) {
            connection.remote_io_capability = Some(io_capability);
            connection.remote_oob_data_present = oob_data_present;
            connection.remote_authentication_requirements = authentication_requirements;
        }
    }

    fn handle_user_confirmation_request(&mut self, addr: BdAddr, numeric_value: u32) {
        self.gap.push_security_request(PendingSecurityRequest {
            addr,
            kind: SecurityRequestKind::UserConfirmation,
        });
        self.push_event(EventMeta::UserConfirmationRequest {
            addr,
            numeric_value,
        });
    }

    fn handle_user_passkey_request(&mut self, addr: BdAddr) {
        if self.gate_pairing(addr, SecurityRequestKind::UserPasskey) {
            return;
        }
        self.emit_user_passkey_request(addr);
    }

    fn emit_user_passkey_request(&mut self, addr: BdAddr) {
        self.gap.push_security_request(PendingSecurityRequest {
            addr,
            kind: SecurityRequestKind::UserPasskey,
        });
        self.push_event(EventMeta::UserPasskeyRequest { addr });
    }

    fn handle_remote_oob_data_request(&mut self, addr: BdAddr) {
        let command = match self.config.security.oob_data {
            Some(oob) => Command::RemoteOobDataRequestReply {
                addr,
                c: *oob.c(),
                r: *oob.r(),
            },
            None => Command::RemoteOobDataRequestNegativeReply(addr),
        };
        let _ = self.enqueue_command(CommandContext::GapSecurity, command);
    }

    fn handle_link_key_notification(&mut self, addr: BdAddr, key: LinkKey, key_type: LinkKeyType) {
        if let Some(connection) = self.gap.connection_mut_by_addr(addr) {
            connection.security.bonded = true;
            if matches!(
                key_type,
                LinkKeyType::AuthenticatedCombination | LinkKeyType::AuthenticatedCombinationP256
            ) {
                connection.security.authenticated = true;
                connection.security.mitm_protected = true;
            }
        }
        self.sync_l2cap_security_by_addr(addr);
        info!(
            "security",
            "link key stored",
            text("addr"),
            hex(&addr.octets())
        );
        self.push_event(EventMeta::LinkKeyNotification {
            addr,
            key,
            key_type,
        });
    }

    fn handle_simple_pairing_complete(&mut self, status: Status, addr: BdAddr) {
        let handle = self
            .gap
            .connection_by_addr(addr)
            .map(|connection| connection.handle);
        let mut changed = false;
        if let Some(connection) = self.gap.connection_mut_by_addr(addr) {
            if status.is_success() {
                connection.security.authenticated = true;
                if self.config.security.authentication_requirements & AUTH_REQUIREMENT_MITM != 0 {
                    connection.security.mitm_protected = true;
                }
            } else {
                connection.security.authenticated = false;
                connection.security.mitm_protected = false;
            }
            // The pairing phase is over, but an `Authentication Requested`
            // procedure is still outstanding: the controller follows this event
            // with `Authentication Complete`. Clearing it here would let a host
            // start another security procedure (typically encryption) too early;
            // some controllers then drop that command, leaving the host waiting
            // for a completion that never comes. The completion or the security
            // timeout clears the procedure instead.
            if !matches!(
                connection.security_procedure,
                Some(SecurityProcedure::Authenticate { .. })
            ) {
                connection.security_procedure = None;
            }
            changed = true;
        }
        if changed {
            self.sync_l2cap_security_by_addr(addr);
        }
        if status.is_success() {
            info!(
                "security",
                "pairing complete",
                text("addr"),
                hex(&addr.octets())
            );
        } else {
            warn!(
                "security",
                "pairing failed",
                text("addr"),
                hex(&addr.octets()),
                u8("status", status.raw())
            );
        }
        let security = self
            .gap
            .connection_by_addr(addr)
            .map(|connection| connection.security)
            .unwrap_or_default();
        self.push_event(EventMeta::AuthenticationComplete {
            handle,
            addr,
            status,
            security,
        });
    }

    fn handle_authentication_complete(&mut self, status: Status, handle: ConnHandle) {
        let addr = self
            .gap
            .connection(handle)
            .map(|connection| connection.addr)
            .unwrap_or(BdAddr::NULL);
        if let Some(connection) = self.gap.connection_mut(handle) {
            connection.security.authenticated = status.is_success();
            if !status.is_success() {
                connection.security.mitm_protected = false;
            }
            // Only the authentication procedure completes here. A pending
            // encryption request keeps its own deadline, so a late or lost
            // completion still surfaces through the security timeout instead of
            // silently wedging the host's security state machine.
            if matches!(
                connection.security_procedure,
                Some(SecurityProcedure::Authenticate { .. })
            ) {
                connection.security_procedure = None;
            }
        }
        self.sync_l2cap_security(handle);
        if status.is_success() {
            info!(
                "security",
                "authentication complete",
                u16("handle", handle.raw())
            );
        } else {
            warn!(
                "security",
                "authentication failed",
                u16("handle", handle.raw()),
                u8("status", status.raw())
            );
        }
        let security = self
            .gap
            .connection(handle)
            .map(|connection| connection.security)
            .unwrap_or_default();
        self.push_event(EventMeta::AuthenticationComplete {
            handle: Some(handle),
            addr,
            status,
            security,
        });
    }

    fn handle_encryption_change(
        &mut self,
        status: Status,
        handle: ConnHandle,
        enabled: bool,
        key_size: Option<u8>,
    ) {
        let Some(connection) = self.gap.connection_mut(handle) else {
            return;
        };
        if status.is_success() {
            connection.security.encrypted = enabled;
            connection.security.key_size = if enabled { key_size.unwrap_or(16) } else { 0 };
        }
        connection.security_procedure = None;
        let security = connection.security;
        self.sync_l2cap_security(handle);
        if status.is_success() {
            info!(
                "security",
                "link encryption changed",
                u16("handle", handle.raw()),
                bool("encrypted", security.encrypted)
            );
        } else {
            warn!(
                "security",
                "encryption procedure failed",
                u16("handle", handle.raw()),
                u8("status", status.raw())
            );
        }
        self.push_event(EventMeta::EncryptionChanged {
            handle,
            enabled: security.encrypted,
            key_size: security.key_size,
            security,
        });
    }

    fn expire_security_procedures(&mut self, now: Instant) {
        let mut expired = [None; MAX_CONNECTIONS];
        let mut count = 0;
        for connection in self.gap.connections.iter().flatten() {
            let Some(procedure) = connection.security_procedure else {
                continue;
            };
            if Instant::reached(now, procedure.deadline()) {
                expired[count] = Some((connection.handle, procedure));
                count += 1;
            }
        }

        for entry in expired.into_iter().flatten() {
            let (handle, procedure) = entry;
            self.clear_security_procedure(handle);
            match procedure {
                SecurityProcedure::Authenticate { .. } => {
                    self.emit_authentication_result(handle, Status::HOST_TIMEOUT);
                }
                SecurityProcedure::Encrypt { .. } => self.emit_encryption_state(handle),
            }
        }
    }

    fn clear_security_procedure(&mut self, handle: ConnHandle) {
        if let Some(connection) = self.gap.connection_mut(handle) {
            connection.security_procedure = None;
        }
    }

    fn emit_authentication_result(&mut self, handle: ConnHandle, status: Status) {
        let addr = self
            .gap
            .connection(handle)
            .map(|connection| connection.addr)
            .unwrap_or(BdAddr::NULL);
        if let Some(connection) = self.gap.connection_mut(handle)
            && !status.is_success()
        {
            connection.security.authenticated = false;
            connection.security.mitm_protected = false;
        }
        self.sync_l2cap_security(handle);
        let security = self
            .gap
            .connection(handle)
            .map(|connection| connection.security)
            .unwrap_or_default();
        self.push_event(EventMeta::AuthenticationComplete {
            handle: Some(handle),
            addr,
            status,
            security,
        });
    }

    fn emit_encryption_state(&mut self, handle: ConnHandle) {
        if let Some(connection) = self.gap.connection(handle) {
            let security = connection.security;
            self.push_event(EventMeta::EncryptionChanged {
                handle,
                enabled: security.encrypted,
                key_size: security.key_size,
                security,
            });
        }
    }

    fn sync_l2cap_security(&mut self, handle: ConnHandle) {
        if let Some(security) = self
            .gap
            .connection(handle)
            .map(|connection| connection.security)
        {
            self.l2cap.set_security(handle, security);
        }
    }

    fn sync_l2cap_security_by_addr(&mut self, addr: BdAddr) {
        if let Some(connection) = self.gap.connection_by_addr(addr) {
            let handle = connection.handle;
            self.sync_l2cap_security(handle);
        }
    }

    fn expire_command(&mut self, context: CommandContext) {
        match context {
            CommandContext::HciInit(stage) => self.fail_init(stage, Status::HOST_TIMEOUT),
            CommandContext::GapInquiry | CommandContext::GapInquiryCancel => {
                if self.gap.inquiry.active {
                    self.gap.inquiry.active = false;
                    self.push_event(EventMeta::InquiryComplete {
                        status: Status::HOST_TIMEOUT,
                    });
                }
            }
            CommandContext::GapRemoteName(addr) => {
                self.finish_remote_name(addr, Status::HOST_TIMEOUT)
            }
            CommandContext::GapRemoteNameCancel(_) => {}
            CommandContext::GapConnect(addr) => {
                let _ = self.gap.take_pending_connect(addr);
                self.push_event(EventMeta::ConnectionFailed {
                    addr,
                    status: Status::HOST_TIMEOUT,
                });
            }
            CommandContext::GapConnectCancel(_) => {}
            CommandContext::GapAccept(addr) => {
                let _ = self.gap.take_pending_incoming(addr);
                self.push_event(EventMeta::ConnectionFailed {
                    addr,
                    status: Status::HOST_TIMEOUT,
                });
            }
            CommandContext::GapReject(_) => {}
            CommandContext::GapDisconnect(handle) => {
                if let Some(connection) = self.gap.connection_mut(handle) {
                    connection.disconnecting = false;
                }
            }
            CommandContext::GapDisconnectRaw(_) => {}
            CommandContext::GapLinkInfo { handle, stage } => {
                self.advance_link_info(handle, stage, false)
            }
            CommandContext::GapLinkSupervision(_) => {}
            CommandContext::GapConfig(_) => {}
            CommandContext::GapAuthenticate(handle) => {
                self.clear_security_procedure(handle);
                self.emit_authentication_result(handle, Status::HOST_TIMEOUT);
            }
            CommandContext::GapEncrypt { handle, .. } => {
                self.clear_security_procedure(handle);
                self.emit_encryption_state(handle);
            }
            CommandContext::GapSecurity => {}
            CommandContext::ScoSetup { acl_handle } => {
                if let Some(index) = self.sco.pending_setup_for_acl(acl_handle) {
                    let pending = self.sco.pending_setups.swap_remove(index);
                    self.push_event(EventMeta::ScoConnectionFailed {
                        addr: pending.addr,
                        status: Status::HOST_TIMEOUT,
                    });
                }
            }
            CommandContext::ScoAccept { addr } => {
                if let Some(index) = self.sco.pending_incoming_for_addr(addr) {
                    let _ = self.sco.pending_incoming.swap_remove(index);
                    self.push_event(EventMeta::ScoConnectionFailed {
                        addr,
                        status: Status::HOST_TIMEOUT,
                    });
                }
            }
            CommandContext::ScoReject { .. } | CommandContext::ScoDisconnectRaw(_) => {}
            CommandContext::ScoDisconnect { handle } => {
                if let Some(link) = self.sco.link_mut(handle) {
                    link.disconnecting = false;
                }
            }
        }
    }

    fn handle_command_result(&mut self, context: CommandContext, status: Status) {
        if status.is_success() {
            return;
        }

        match context {
            CommandContext::HciInit(stage) => {
                if Self::tolerate_init_error(stage, status) {
                    self.start_init_stage(stage.next());
                } else {
                    self.fail_init(stage, status);
                }
            }
            CommandContext::GapInquiry | CommandContext::GapInquiryCancel => {
                if self.gap.inquiry.active {
                    self.gap.inquiry.active = false;
                    self.push_event(EventMeta::InquiryComplete { status });
                }
            }
            CommandContext::GapRemoteName(addr) => self.finish_remote_name(addr, status),
            CommandContext::GapRemoteNameCancel(_) => {}
            CommandContext::GapConnect(addr) => {
                let _ = self.gap.take_pending_connect(addr);
                self.push_event(EventMeta::ConnectionFailed { addr, status });
            }
            CommandContext::GapConnectCancel(_) => {}
            CommandContext::GapAccept(addr) => {
                let _ = self.gap.take_pending_incoming(addr);
                self.push_event(EventMeta::ConnectionFailed { addr, status });
            }
            CommandContext::GapReject(_) => {}
            CommandContext::GapDisconnect(handle) => {
                // A link the controller already dropped can surface as a failed
                // `Disconnect` instead of `Disconnection Complete`. Other
                // statuses mean the link is still there, so keep it and let the
                // application retry: Intel controllers answer a teardown race
                // with `Invalid HCI Command Parameters` while the connection
                // still exists, and dropping it locally would leave the host
                // unable to page the peer again (`Connection Already Exists`).
                if status == Status::UNKNOWN_CONNECTION_IDENTIFIER {
                    self.drop_lost_link(handle, status);
                } else if let Some(connection) = self.gap.connection_mut(handle) {
                    connection.disconnecting = false;
                }
            }
            CommandContext::GapDisconnectRaw(_) => {}
            CommandContext::GapLinkInfo { handle, stage } => {
                self.advance_link_info(handle, stage, false)
            }
            CommandContext::GapLinkSupervision(_) => {}
            CommandContext::GapConfig(_) => {}
            CommandContext::GapAuthenticate(handle) => {
                self.clear_security_procedure(handle);
                self.emit_authentication_result(handle, status);
            }
            CommandContext::GapEncrypt { handle, .. } => {
                self.clear_security_procedure(handle);
                self.emit_encryption_state(handle);
            }
            CommandContext::GapSecurity => {}
            CommandContext::ScoSetup { acl_handle } => {
                if let Some(index) = self.sco.pending_setup_for_acl(acl_handle) {
                    let pending = self.sco.pending_setups.swap_remove(index);
                    self.push_event(EventMeta::ScoConnectionFailed {
                        addr: pending.addr,
                        status,
                    });
                }
            }
            CommandContext::ScoAccept { addr } => {
                if let Some(index) = self.sco.pending_incoming_for_addr(addr) {
                    let _ = self.sco.pending_incoming.swap_remove(index);
                    self.push_event(EventMeta::ScoConnectionFailed { addr, status });
                }
            }
            CommandContext::ScoReject { .. } | CommandContext::ScoDisconnectRaw(_) => {}
            CommandContext::ScoDisconnect { handle } => {
                if status == Status::UNKNOWN_CONNECTION_IDENTIFIER {
                    if self.sco.remove(handle).is_some() {
                        self.push_event(EventMeta::ScoDisconnected {
                            handle,
                            reason: status,
                        });
                    }
                } else if let Some(link) = self.sco.link_mut(handle) {
                    link.disconnecting = false;
                }
            }
        }
    }

    fn start_init_stage(&mut self, mut stage: InitStage) {
        loop {
            if matches!(stage, InitStage::Ready) {
                self.init = InitState::Complete;
                self.push_event(EventMeta::Ready {
                    bd_addr: self.hci.bd_addr,
                    acl_mtu: self.hci.acl_mtu,
                });
                return;
            }

            self.init = InitState::Running(stage);
            if self.init_stage_applicable(stage) {
                let command = self.command_for_stage(stage);
                if let Some(command) = command {
                    debug!("hci", "init stage", text(stage.name()));
                    if self
                        .enqueue_command(CommandContext::HciInit(stage), command)
                        .is_err()
                    {
                        self.fail_init(stage, Status::MEMORY_CAPACITY_EXCEEDED);
                    }
                    return;
                }
            }

            stage = stage.next();
        }
    }

    fn init_stage_applicable(&self, stage: InitStage) -> bool {
        let lmp_version = self
            .hci
            .local_version
            .map(|version| version.lmp_version)
            .unwrap_or(0);

        match stage {
            InitStage::WriteSimplePairingMode => {
                self.config.security.simple_pairing && lmp_version >= 0x04
            }
            InitStage::WriteSecureConnectionsHostSupport => {
                self.config.security.secure_connections && lmp_version >= 0x07
            }
            InitStage::WriteAuthenticationEnable => self.config.security.authentication,
            InitStage::WriteExtendedInquiryResponse => self.config.eir.is_some(),
            InitStage::WriteInquiryMode => self.config.inquiry_mode.is_some(),
            InitStage::SetControllerToHostFlowControl | InitStage::HostBufferSize => {
                self.config.controller_to_host_flow_control
            }
            InitStage::WriteSynchronousFlowControlEnable => {
                self.config.sco_over_hci && self.config.controller_to_host_flow_control
            }
            InitStage::WriteScoRouting => {
                if !self.config.sco_over_hci {
                    return false;
                }
                let Some(version) = self.hci.local_version else {
                    return false;
                };
                matches!(
                    version.manufacturer,
                    manufacturer::BROADCOM | manufacturer::CYPRESS | manufacturer::INFINEON
                )
            }
            InitStage::WriteVoiceSetting => self.config.voice_setting.is_some(),
            _ => true,
        }
    }

    fn command_for_stage(&self, stage: InitStage) -> Option<Command> {
        let command = match stage {
            InitStage::Reset => Command::Reset,
            InitStage::ReadLocalVersionInformation => Command::ReadLocalVersionInformation,
            InitStage::ReadBdAddr => Command::ReadBdAddr,
            InitStage::ReadBufferSize => Command::ReadBufferSize,
            InitStage::ReadLocalSupportedFeatures => Command::ReadLocalSupportedFeatures,
            InitStage::SetEventMask => Command::SetEventMask(EVENT_MASK_DEFAULT),
            InitStage::SetEventMaskPage2 => Command::SetEventMaskPage2(EVENT_MASK_PAGE_2_DEFAULT),
            InitStage::WriteLocalName => Command::WriteLocalName(self.config.local_name.clone()),
            InitStage::WriteClassOfDevice => {
                Command::WriteClassOfDevice(self.config.class_of_device)
            }
            InitStage::WriteExtendedInquiryResponse => {
                let eir = self.config.eir?;
                let mut data = [0u8; MAX_EIR_LEN];
                let bytes = eir.as_bytes();
                data[..bytes.len()].copy_from_slice(bytes);
                Command::WriteExtendedInquiryResponse {
                    fec_required: eir.fec_required(),
                    data,
                }
            }
            InitStage::WriteInquiryMode => Command::WriteInquiryMode(
                self.config
                    .inquiry_mode
                    .unwrap_or(InquiryMode::RssiAndExtended),
            ),
            InitStage::WriteScanEnable => Command::WriteScanEnable(self.config.scan_enable),
            InitStage::WritePageTimeout => Command::WritePageTimeout(self.config.page_timeout),
            InitStage::WriteConnectionAcceptTimeout => {
                Command::WriteConnectionAcceptTimeout(self.config.connection_accept_timeout)
            }
            InitStage::WriteSimplePairingMode => Command::WriteSimplePairingMode(true),
            InitStage::WriteSecureConnectionsHostSupport => {
                Command::WriteSecureConnectionsHostSupport(true)
            }
            InitStage::WriteAuthenticationEnable => Command::WriteAuthenticationEnable(true),
            InitStage::SetControllerToHostFlowControl => {
                // Bit 0 enables ACL flow control and bit 1 synchronous flow
                // control. Without the synchronous bit the controller does not
                // report `NumberOfCompletedPackets` for SCO/eSCO packets, so
                // the host's SCO credits never return and audio stalls after a
                // few packets. A controller may reject the combined value with
                // `Command Disallowed`; the stage is optional, and the
                // advertised buffer counts then stop acting as credit limits
                // for both ACL and synchronous traffic.
                Command::SetControllerToHostFlowControl(0x03)
            }
            InitStage::HostBufferSize => {
                // Advertise host buffers no longer than the controller's own
                // data packet lengths. Some controllers reject a
                // `Host Buffer Size` that exceeds the values they reported in
                // `Read Buffer Size`; the static capacities are the fallback
                // when the controller reported nothing.
                let acl_limit = if self.hci.acl_mtu == 0 {
                    ACL_MTU.min(usize::from(u16::MAX)) as u16
                } else {
                    self.hci.acl_mtu
                };
                let sco_limit = if self.hci.sco_mtu == 0 {
                    SCO_MTU.min(usize::from(u8::MAX)) as u8
                } else {
                    self.hci.sco_mtu
                };
                Command::HostBufferSize {
                    acl_mtu: self.config.host_acl_mtu.min(acl_limit),
                    sco_mtu: self.config.host_sco_mtu.min(sco_limit),
                    acl_packets: self.config.host_acl_packets,
                    sco_packets: self.config.host_sco_packets,
                }
            }
            InitStage::WriteSynchronousFlowControlEnable => {
                Command::WriteSynchronousFlowControlEnable(true)
            }
            InitStage::WriteScoRouting => {
                Command::WriteScoPcmIntParam(ScoPcmIntParams::HCI_TRANSPORT)
            }
            InitStage::WriteVoiceSetting => {
                Command::WriteVoiceSetting(self.config.voice_setting.unwrap_or_default())
            }
            InitStage::Ready => return None,
        };
        Some(command)
    }

    fn handle_command_complete(
        &mut self,
        num_hci_command_packets: u8,
        opcode: u16,
        params: &[u8],
    ) -> Result<(), Error> {
        self.hci.command_credits = num_hci_command_packets;

        let Some(in_flight) = self.in_flight.take() else {
            return Ok(());
        };
        if in_flight.opcode != opcode {
            self.in_flight = Some(in_flight);
            return Ok(());
        }

        let Some(&raw_status) = params.first() else {
            self.in_flight = Some(in_flight);
            return Err(Error::Malformed);
        };
        let status = Status::new(raw_status);

        match in_flight.context {
            CommandContext::HciInit(stage) => self.complete_init_stage(stage, status, params)?,
            context => self.handle_command_result(context, status),
        }
        Ok(())
    }

    fn handle_command_status(
        &mut self,
        status: Status,
        num_hci_command_packets: u8,
        opcode: u16,
    ) -> Result<(), Error> {
        self.hci.command_credits = num_hci_command_packets;

        let Some(in_flight) = self.in_flight.take() else {
            return Ok(());
        };
        if in_flight.opcode != opcode {
            self.in_flight = Some(in_flight);
            return Ok(());
        }

        match in_flight.context {
            CommandContext::HciInit(stage) => {
                if status.is_success() {
                    // The initialization commands are synchronous and must
                    // complete with Command Complete, which carries the return
                    // parameters. A success status alone is a protocol error.
                    self.fail_init(stage, Status::HOST_PROTOCOL_ERROR);
                } else if Self::tolerate_init_error(stage, status) {
                    self.start_init_stage(stage.next());
                } else {
                    self.fail_init(stage, status);
                }
            }
            context => self.handle_command_result(context, status),
        }
        Ok(())
    }

    fn complete_init_stage(
        &mut self,
        stage: InitStage,
        status: Status,
        params: &[u8],
    ) -> Result<(), Error> {
        if status.is_success() {
            if self.apply_init_return(stage, params).is_err() {
                self.fail_init(stage, Status::HOST_PROTOCOL_ERROR);
                return Ok(());
            }
            self.start_init_stage(stage.next());
        } else if Self::tolerate_init_error(stage, status) {
            warn!(
                "hci",
                "optional init stage failed",
                text(stage.name()),
                u8("status", status.raw())
            );
            self.start_init_stage(stage.next());
        } else {
            self.fail_init(stage, status);
        }
        Ok(())
    }

    fn apply_init_return(&mut self, stage: InitStage, params: &[u8]) -> Result<(), Error> {
        let payload = params.get(1..).ok_or(Error::Malformed)?;

        match stage {
            InitStage::ReadLocalVersionInformation => {
                let bytes = payload.get(..8).ok_or(Error::Malformed)?;
                self.hci.local_version = Some(LocalVersion {
                    hci_version: bytes[0],
                    hci_revision: u16::from_le_bytes([bytes[1], bytes[2]]),
                    lmp_version: bytes[3],
                    manufacturer: u16::from_le_bytes([bytes[4], bytes[5]]),
                    lmp_subversion: u16::from_le_bytes([bytes[6], bytes[7]]),
                });
            }
            InitStage::ReadBdAddr => {
                let bytes = payload.get(..6).ok_or(Error::Malformed)?;
                let mut addr = [0u8; 6];
                addr.copy_from_slice(bytes);
                self.hci.bd_addr = BdAddr::new(addr);
                self.hci.has_bd_addr = true;
            }
            InitStage::ReadBufferSize => {
                let bytes = payload.get(..7).ok_or(Error::Malformed)?;
                self.hci.acl_mtu = u16::from_le_bytes([bytes[0], bytes[1]]);
                self.hci.sco_mtu = bytes[2];
                self.hci.acl_total_packets = u16::from_le_bytes([bytes[3], bytes[4]]);
                self.hci.sco_total_packets = u16::from_le_bytes([bytes[5], bytes[6]]);
            }
            InitStage::ReadLocalSupportedFeatures => {
                let bytes = payload.get(..8).ok_or(Error::Malformed)?;
                self.hci.local_features.copy_from_slice(bytes);
            }
            InitStage::SetControllerToHostFlowControl => {
                // The controller now reports `NumberOfCompletedPackets` for
                // outbound ACL traffic, and expects `Host Number Of Completed
                // Packets` for the inbound direction. Both flags are set by
                // this stage; without the second command the controller stalls
                // inbound data after the advertised host buffer count.
                self.hci.acl_flow_control = true;
                self.hci.host_flow_control = true;
            }
            _ => {}
        }

        Ok(())
    }

    fn tolerate_init_error(stage: InitStage, status: Status) -> bool {
        stage.is_optional() && matches!(status.raw(), 0x01 | 0x0c | 0x11 | 0x12)
    }

    fn fail_init(&mut self, stage: InitStage, status: Status) {
        error!(
            "hci",
            "initialization failed",
            text(stage.name()),
            u8("status", status.raw())
        );
        self.init = InitState::Failed(stage);
        self.push_event(EventMeta::InitFailed { stage, status });
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InitState {
    Idle,
    Running(InitStage),
    Complete,
    Failed(InitStage),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CommandContext {
    HciInit(InitStage),
    GapInquiry,
    GapInquiryCancel,
    GapRemoteName(BdAddr),
    GapRemoteNameCancel(BdAddr),
    GapConnect(BdAddr),
    GapConnectCancel(BdAddr),
    GapAccept(BdAddr),
    GapReject(BdAddr),
    GapDisconnect(ConnHandle),
    GapDisconnectRaw(ConnHandle),
    GapLinkInfo {
        handle: ConnHandle,
        stage: LinkInfoStage,
    },
    GapLinkSupervision(ConnHandle),
    GapConfig(ConfigKind),
    GapAuthenticate(ConnHandle),
    GapEncrypt {
        handle: ConnHandle,
        enable: bool,
    },
    GapSecurity,
    ScoSetup {
        acl_handle: ConnHandle,
    },
    ScoAccept {
        addr: BdAddr,
    },
    ScoReject {
        addr: BdAddr,
    },
    ScoDisconnect {
        handle: ConnHandle,
    },
    ScoDisconnectRaw(ConnHandle),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConfigKind {
    LocalName,
    ClassOfDevice,
    ExtendedInquiryResponse,
    ScanEnable,
    PageTimeout,
    ConnectionAcceptTimeout,
    VoiceSetting,
}

struct QueuedCommand {
    context: CommandContext,
    command: Command,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct InFlight {
    opcode: u16,
    context: CommandContext,
    deadline: Instant,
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
    /// Whether the controller reports ACL completions.
    ///
    /// Set once `Set Controller To Host Flow Control` succeeds. Until then the
    /// advertised ACL buffer count is not a credit limit: the controller does
    /// not report `NumberOfCompletedPackets` for ACL traffic, so the
    /// outstanding count would never decrease and gating on it would stall.
    acl_flow_control: bool,
    /// Whether controller-to-host flow control is enabled.
    ///
    /// Set once `Set Controller To Host Flow Control` succeeds. The host must
    /// then return buffers with `Host Number Of Completed Packets`, otherwise
    /// the controller stops delivering ACL and synchronous data after the
    /// advertised `HostBufferSize` counts are used.
    host_flow_control: bool,
    /// Whether the missing-synchronous-completion diagnostic has been logged.
    sco_missing_completions_logged: bool,
    command_credits: u8,
    local_version: Option<LocalVersion>,
    local_features: [u8; 8],
    unknown_completed_packets: u32,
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
            sco_missing_completions_logged: false,
            // The host starts with one command credit until the controller
            // reports the real value.
            command_credits: 1,
            local_version: None,
            local_features: [0; 8],
            unknown_completed_packets: 0,
        }
    }
}

#[cfg(feature = "raw-acl")]
struct AclTxState<const ACL_MTU: usize> {
    queue: Deque<PendingAcl<ACL_MTU>, MAX_PENDING_ACL>,
}

#[cfg(feature = "raw-acl")]
impl<const ACL_MTU: usize> AclTxState<ACL_MTU> {
    const fn new() -> Self {
        Self {
            queue: Deque::new(),
        }
    }
}

#[cfg(feature = "raw-acl")]
struct PendingAcl<const ACL_MTU: usize> {
    handle: ConnHandle,
    pb: PbFlag,
    data: Vec<u8, ACL_MTU>,
    offset: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum EventMeta {
    Ready {
        bd_addr: BdAddr,
        acl_mtu: u16,
    },
    InitFailed {
        stage: InitStage,
        status: Status,
    },
    DeviceDiscovered {
        slot: usize,
    },
    InquiryComplete {
        status: Status,
    },
    RemoteName {
        addr: BdAddr,
    },
    ConnectionRequest {
        addr: BdAddr,
        class_of_device: ClassOfDevice,
    },
    Connected {
        handle: ConnHandle,
        addr: BdAddr,
        role: Role,
    },
    ConnectionFailed {
        addr: BdAddr,
        status: Status,
    },
    Disconnected {
        handle: ConnHandle,
        addr: BdAddr,
        reason: Status,
    },
    ScoConnectionRequest {
        addr: BdAddr,
        link_type: ScoLinkType,
    },
    ScoConnected {
        handle: ConnHandle,
        acl_handle: ConnHandle,
        addr: BdAddr,
        link_type: ScoLinkType,
    },
    ScoConnectionFailed {
        addr: BdAddr,
        status: Status,
    },
    ScoDisconnected {
        handle: ConnHandle,
        reason: Status,
    },
    ScoData {
        handle: ConnHandle,
    },
    ScoTxReady {
        handle: ConnHandle,
    },
    ScoRxOverrun {
        handle: ConnHandle,
    },
    ScoConnectionChanged {
        handle: ConnHandle,
        transmission_interval: u8,
        retransmission_window: u8,
        rx_packet_length: u16,
        tx_packet_length: u16,
    },
    HardwareError {
        code: u8,
    },
    DataBufferOverflow {
        link_type: u8,
    },
    FlushOccurred {
        handle: ConnHandle,
    },
    L2capChannelRequest {
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
    },
    L2capChannelOpened {
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        mtu: u16,
        direction: ChannelDirection,
    },
    L2capData {
        handle: ConnHandle,
        cid: ChannelId,
    },
    L2capChannelClosed {
        handle: ConnHandle,
        cid: ChannelId,
        reason: Status,
    },
    L2capTxReady {
        cid: ChannelId,
    },
    RxOverrun {
        handle: ConnHandle,
        cid: Option<ChannelId>,
    },
    L2capFlush {
        handle: ConnHandle,
        cid: ChannelId,
        first_seq: u8,
        last_seq: u8,
    },
    LinkKeyRequest {
        addr: BdAddr,
    },
    LinkKeyNotification {
        addr: BdAddr,
        key: LinkKey,
        key_type: LinkKeyType,
    },
    IoCapabilityRequest {
        addr: BdAddr,
    },
    PairingRequest {
        addr: BdAddr,
    },
    UserConfirmationRequest {
        addr: BdAddr,
        numeric_value: u32,
    },
    UserPasskeyRequest {
        addr: BdAddr,
    },
    UserPasskeyNotification {
        addr: BdAddr,
        passkey: u32,
    },
    PinCodeRequest {
        addr: BdAddr,
    },
    AuthenticationComplete {
        handle: Option<ConnHandle>,
        addr: BdAddr,
        status: Status,
        security: SecurityState,
    },
    EncryptionChanged {
        handle: ConnHandle,
        enabled: bool,
        key_size: u8,
        security: SecurityState,
    },
    SecurityRequired {
        handle: ConnHandle,
        psm: u16,
        requirements: SecurityRequirements,
    },
    SdpServiceRecord {
        handle: ConnHandle,
        record_handle: u32,
        offset: usize,
        len: usize,
    },
    SdpComplete {
        handle: ConnHandle,
        total_records: u16,
    },
    SdpMore {
        handle: ConnHandle,
    },
    SdpError {
        handle: ConnHandle,
        error: SdpError,
    },
    SdpRawResponse {
        handle: ConnHandle,
        offset: usize,
        len: usize,
    },
    SdpServerConfigError {
        error: SdpError,
    },
}

impl EventMeta {
    fn to_event(self) -> Option<Event<'static>> {
        match self {
            Self::Ready { bd_addr, acl_mtu } => Some(Event::Ready { bd_addr, acl_mtu }),
            Self::InitFailed { stage, status } => Some(Event::InitFailed { stage, status }),
            Self::InquiryComplete { status } => Some(Event::InquiryComplete { status }),
            Self::ConnectionRequest {
                addr,
                class_of_device,
            } => Some(Event::ConnectionRequest {
                addr,
                cod: class_of_device,
            }),
            Self::Connected { handle, addr, role } => Some(Event::Connected { handle, addr, role }),
            Self::ConnectionFailed { addr, status } => {
                Some(Event::ConnectionFailed { addr, status })
            }
            Self::Disconnected {
                handle,
                addr,
                reason,
            } => Some(Event::Disconnected {
                handle,
                addr,
                reason,
            }),
            Self::ScoConnectionRequest { addr, link_type } => {
                Some(Event::ScoConnectionRequest { addr, link_type })
            }
            Self::ScoConnected {
                handle,
                acl_handle,
                addr,
                link_type,
            } => Some(Event::ScoConnected {
                handle,
                acl_handle,
                addr,
                link_type,
            }),
            Self::ScoConnectionFailed { addr, status } => {
                Some(Event::ScoConnectionFailed { addr, status })
            }
            Self::ScoDisconnected { handle, reason } => {
                Some(Event::ScoDisconnected { handle, reason })
            }
            Self::ScoTxReady { handle } => Some(Event::ScoTxReady { handle }),
            Self::ScoRxOverrun { handle } => Some(Event::ScoRxOverrun { handle }),
            Self::ScoConnectionChanged {
                handle,
                transmission_interval,
                retransmission_window,
                rx_packet_length,
                tx_packet_length,
            } => Some(Event::ScoConnectionChanged {
                handle,
                transmission_interval,
                retransmission_window,
                rx_packet_length,
                tx_packet_length,
            }),
            Self::HardwareError { code } => Some(Event::HardwareError { code }),
            Self::DataBufferOverflow { link_type } => Some(Event::DataBufferOverflow { link_type }),
            Self::FlushOccurred { handle } => Some(Event::FlushOccurred { handle }),
            Self::L2capChannelRequest { handle, cid, psm } => {
                Some(Event::L2capChannelRequest { handle, cid, psm })
            }
            Self::L2capChannelOpened {
                handle,
                cid,
                psm,
                mtu,
                direction,
            } => Some(Event::L2capChannelOpened {
                handle,
                cid,
                psm,
                mtu,
                direction,
            }),
            Self::L2capChannelClosed {
                handle,
                cid,
                reason,
            } => Some(Event::L2capChannelClosed {
                handle,
                cid,
                reason,
            }),
            Self::L2capTxReady { cid } => Some(Event::L2capTxReady { cid }),
            Self::RxOverrun { handle, cid } => Some(Event::RxOverrun { handle, cid }),
            Self::L2capFlush {
                handle,
                cid,
                first_seq,
                last_seq,
            } => Some(Event::L2capFlush {
                handle,
                cid,
                first_seq,
                last_seq,
            }),
            Self::LinkKeyRequest { addr } => Some(Event::LinkKeyRequest { addr }),
            Self::LinkKeyNotification {
                addr,
                key,
                key_type,
            } => Some(Event::LinkKeyNotification {
                addr,
                key,
                key_type,
            }),
            Self::IoCapabilityRequest { addr } => Some(Event::IoCapabilityRequest { addr }),
            Self::PairingRequest { addr } => Some(Event::PairingRequest { addr }),
            Self::UserConfirmationRequest {
                addr,
                numeric_value,
            } => Some(Event::UserConfirmationRequest {
                addr,
                numeric_value,
            }),
            Self::UserPasskeyRequest { addr } => Some(Event::UserPasskeyRequest { addr }),
            Self::UserPasskeyNotification { addr, passkey } => {
                Some(Event::UserPasskeyNotification { addr, passkey })
            }
            Self::PinCodeRequest { addr } => Some(Event::PinCodeRequest { addr }),
            Self::AuthenticationComplete {
                handle,
                addr,
                status,
                security,
            } => Some(Event::AuthenticationComplete {
                handle,
                addr,
                status,
                security,
            }),
            Self::EncryptionChanged {
                handle,
                enabled,
                key_size,
                security,
            } => Some(Event::EncryptionChanged {
                handle,
                enabled,
                key_size,
                security,
            }),
            Self::SecurityRequired {
                handle,
                psm,
                requirements,
            } => Some(Event::SecurityRequired {
                handle,
                psm,
                requirements,
            }),
            Self::SdpComplete {
                handle,
                total_records,
            } => Some(Event::SdpComplete {
                handle,
                total_records,
            }),
            Self::SdpMore { handle } => Some(Event::SdpMore { handle }),
            Self::SdpError { handle, error } => Some(Event::SdpError { handle, error }),
            Self::SdpServerConfigError { error } => Some(Event::SdpServerConfigError { error }),
            // Payload-bearing variants are resolved in `poll_event`.
            Self::DeviceDiscovered { .. }
            | Self::RemoteName { .. }
            | Self::L2capData { .. }
            | Self::ScoData { .. }
            | Self::SdpServiceRecord { .. }
            | Self::SdpRawResponse { .. } => None,
        }
    }
}

/// Builds the negative reply that aborts the controller prompt of `kind`.
fn negative_security_reply(kind: SecurityRequestKind, addr: BdAddr, reason: Status) -> Command {
    match kind {
        SecurityRequestKind::LinkKey => Command::LinkKeyRequestNegativeReply(addr),
        SecurityRequestKind::PinCode => Command::PinCodeRequestNegativeReply(addr),
        SecurityRequestKind::IoCapability => {
            Command::IoCapabilityRequestNegativeReply { addr, reason }
        }
        SecurityRequestKind::UserConfirmation => {
            Command::UserConfirmationRequestNegativeReply(addr)
        }
        SecurityRequestKind::UserPasskey => Command::UserPasskeyRequestNegativeReply(addr),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_stack() -> Stack<4, 8, 16, 672, 16> {
        Stack::new(StackConfig::default())
    }

    #[test]
    fn command_timeout_fails_initialization() {
        let now = Instant::from_micros(0);
        let mut stack = test_stack();
        stack.init(now);

        let command = stack.poll_command().unwrap();
        assert_eq!(command.opcode(), crate::hci::codes::op::RESET);
        let deadline = stack.next_deadline().unwrap();

        stack.handle_timeout(deadline);
        assert!(stack.next_deadline().is_none());
        assert!(!stack.is_initialized());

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
        assert_eq!(command.opcode(), crate::hci::codes::op::RESET);
        stack.handle_timeout(stack.next_deadline().unwrap());
        let _ = stack.poll_event().unwrap();
        assert!(!stack.is_initialized());

        // A failed attempt is otherwise final for the stack's lifetime.
        assert!(stack.retry_init(now));
        assert!(!stack.is_initialized());

        // The sequence starts over from the reset, with a credit to send it.
        assert_eq!(stack.command_credits(), 1);
        let command = stack.poll_command().unwrap();
        assert_eq!(command.opcode(), crate::hci::codes::op::RESET);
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
        // Host flow control succeeded, so the controller reports completions
        // and the advertised buffer count is a real credit limit.
        stack.hci.acl_flow_control = true;
        let handle = ConnHandle::new(1).unwrap();

        stack
            .queue_acl(handle, PbFlag::Complete, &[1, 2, 3])
            .unwrap();
        let mut out = [0u8; 16];
        let tx = stack.poll_acl(&mut out).unwrap();
        assert_eq!(tx.handle, handle);
        assert_eq!(tx.pb, PbFlag::Complete);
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
    fn acl_buffer_count_does_not_gate_without_flow_control() {
        let mut stack = test_stack();
        stack.hci.acl_mtu = 16;
        stack.hci.acl_total_packets = 1;
        // Host flow control is off, so the controller does not report ACL
        // completions. Gating on the advertised count would stall after one
        // fragment because `acl_outstanding` would never decrease.
        assert!(!stack.hci.acl_flow_control);

        let handle = ConnHandle::new(1).unwrap();
        let mut out = [0u8; 16];
        for byte in 0..3u8 {
            stack.queue_acl(handle, PbFlag::Complete, &[byte]).unwrap();
            let tx = stack.poll_acl(&mut out).unwrap();
            assert_eq!(tx.data, &[byte]);
        }
        assert_eq!(stack.outstanding_acl_packets(), 3);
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
    fn event_queue_overflow_is_observable() {
        let mut stack = test_stack();
        for code in 0..=16u8 {
            stack
                .handle_hci_event(Instant::ZERO, 0x10, &[code])
                .unwrap();
        }

        assert_eq!(stack.events_dropped(), 1);
        let mut count = 0;
        while stack.poll_event().is_some() {
            count += 1;
        }
        assert_eq!(count, 16);
    }
}
