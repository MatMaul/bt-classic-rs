//! The sans-IO stack core: ingress, egress, command scheduling, and bounded
//! queues.

use heapless::{Deque, String, Vec};

use crate::addr::{BdAddr, ClassOfDevice, ConnHandle};
use crate::error::Error;
use crate::event::Event;
use crate::gap::{ScanEnable, SecurityConfig};
use crate::hci::{
    Command, PbFlag, Status,
    codes::{EVENT_MASK_DEFAULT, EVENT_MASK_PAGE_2_DEFAULT},
    event::{self, HciEvent},
};
use crate::time::{Duration, Instant};

/// The maximum number of queued HCI commands.
const MAX_PENDING_COMMANDS: usize = 4;

/// The maximum number of queued outbound ACL messages.
const MAX_PENDING_ACL: usize = 2;

/// Stack configuration.
#[derive(Clone, Debug)]
pub struct StackConfig {
    /// Local device name written during initialization.
    pub local_name: String<248>,
    /// Local Class of Device.
    pub class_of_device: ClassOfDevice,
    /// Inquiry/page scan enable setting.
    pub scan_enable: ScanEnable,
    /// Page timeout in baseband slots (0.625 ms units).
    pub page_timeout: u16,
    /// Connection accept timeout in baseband slots (0.625 ms units).
    pub connection_accept_timeout: u16,
    /// Security policy used during initialization.
    pub security: SecurityConfig,
    /// Configure controller-to-host flow control during initialization.
    pub controller_to_host_flow_control: bool,
    /// Host ACL buffer size advertised when controller-to-host flow control is
    /// configured.
    pub host_acl_mtu: u16,
    /// Host ACL packet count advertised when controller-to-host flow control is
    /// configured.
    pub host_acl_packets: u16,
    /// Maximum time to wait for a command completion or status event.
    pub command_timeout: Duration,
}

impl Default for StackConfig {
    fn default() -> Self {
        let mut local_name = String::new();
        // The string is shorter than the fixed capacity.
        let _ = local_name.push_str("bt-classic-sansio");
        Self {
            local_name,
            class_of_device: ClassOfDevice::UNSPECIFIED,
            scan_enable: ScanEnable::None,
            page_timeout: 0x2000,
            connection_accept_timeout: 0x1fa0,
            security: SecurityConfig::default(),
            controller_to_host_flow_control: false,
            host_acl_mtu: 1024,
            host_acl_packets: 8,
            command_timeout: Duration::from_secs(5),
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
    /// `Write Local Name`
    WriteLocalName,
    /// `Write Class of Device`
    WriteClassOfDevice,
    /// `Write Scan Enable`
    WriteScanEnable,
    /// `Write Page Timeout`
    WritePageTimeout,
    /// `Write Connection Accept Timeout`
    WriteConnectionAcceptTimeout,
    /// `Write Simple Pairing Mode`
    WriteSimplePairingMode,
    /// `Write Secure Connections Host Support`
    WriteSecureConnectionsHostSupport,
    /// `Write Authentication Enable`
    WriteAuthenticationEnable,
    /// `Set Controller To Host Flow Control`
    SetControllerToHostFlowControl,
    /// `Host Buffer Size`
    HostBufferSize,
    /// Initialization is complete.
    Ready,
}

impl InitStage {
    const fn next(self) -> Self {
        match self {
            Self::Reset => Self::ReadLocalVersionInformation,
            Self::ReadLocalVersionInformation => Self::ReadBdAddr,
            Self::ReadBdAddr => Self::ReadBufferSize,
            Self::ReadBufferSize => Self::ReadLocalSupportedFeatures,
            Self::ReadLocalSupportedFeatures => Self::SetEventMask,
            Self::SetEventMask => Self::SetEventMaskPage2,
            Self::SetEventMaskPage2 => Self::WriteLocalName,
            Self::WriteLocalName => Self::WriteClassOfDevice,
            Self::WriteClassOfDevice => Self::WriteScanEnable,
            Self::WriteScanEnable => Self::WritePageTimeout,
            Self::WritePageTimeout => Self::WriteConnectionAcceptTimeout,
            Self::WriteConnectionAcceptTimeout => Self::WriteSimplePairingMode,
            Self::WriteSimplePairingMode => Self::WriteSecureConnectionsHostSupport,
            Self::WriteSecureConnectionsHostSupport => Self::WriteAuthenticationEnable,
            Self::WriteAuthenticationEnable => Self::SetControllerToHostFlowControl,
            Self::SetControllerToHostFlowControl => Self::HostBufferSize,
            Self::HostBufferSize | Self::Ready => Self::Ready,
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
        )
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
/// - `MAX_CONNECTIONS`: ACL connection table capacity (used from M2).
/// - `MAX_L2CAP_CHANNELS`: L2CAP channel capacity (used from M3).
/// - `ACL_MTU`: maximum HCI ACL payload buffered by the host.
/// - `L2CAP_MTU`: maximum L2CAP PDU size (used from M3).
/// - `MAX_EVENTS`: application event queue capacity.
#[allow(clippy::type_complexity)]
pub struct Stack<
    const MAX_CONNECTIONS: usize = 4,
    const MAX_L2CAP_CHANNELS: usize = 8,
    const ACL_MTU: usize = 1024,
    const L2CAP_MTU: usize = 672,
    const MAX_EVENTS: usize = 16,
> {
    config: StackConfig,
    now: Instant,
    hci: HciState,
    init: InitState,
    events: Deque<EventMeta, MAX_EVENTS>,
    events_dropped: u32,
    commands: Deque<QueuedCommand, MAX_PENDING_COMMANDS>,
    in_flight: Option<InFlight>,
    acl_tx: AclTxState<ACL_MTU>,
}

/// The default stack capacities from the architecture plan.
pub type DefaultStack = Stack<4, 8, 1024, 672, 16>;

impl<
    const MAX_CONNECTIONS: usize,
    const MAX_L2CAP_CHANNELS: usize,
    const ACL_MTU: usize,
    const L2CAP_MTU: usize,
    const MAX_EVENTS: usize,
> Stack<MAX_CONNECTIONS, MAX_L2CAP_CHANNELS, ACL_MTU, L2CAP_MTU, MAX_EVENTS>
{
    /// Creates a stack in the uninitialized state.
    pub fn new(config: StackConfig) -> Self {
        Self {
            config,
            now: Instant::ZERO,
            hci: HciState::new(),
            init: InitState::Idle,
            events: Deque::new(),
            events_dropped: 0,
            commands: Deque::new(),
            in_flight: None,
            acl_tx: AclTxState::new(),
        }
    }

    /// Starts the HCI initialization sequence.
    ///
    /// Repeated calls are ignored. The controller is ready when
    /// [`Event::Ready`] is returned from [`Self::poll_event`].
    pub fn init(&mut self, now: Instant) {
        self.now = now;
        if matches!(self.init, InitState::Idle) {
            self.start_init_stage(InitStage::Reset);
        }
    }

    // ---- ingress ----

    /// Handles an HCI event.
    ///
    /// Malformed known events return [`Error::Malformed`] and leave protocol
    /// state unchanged. Unknown event codes are ignored.
    pub fn handle_hci_event(&mut self, now: Instant, code: u8, params: &[u8]) -> Result<(), Error> {
        self.now = now;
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
                for (_, completed) in handles {
                    self.hci.acl_outstanding = self.hci.acl_outstanding.saturating_sub(completed);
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
                self.push_event(EventMeta::FlushOccurred { handle });
                Ok(())
            }
            // Connection, discovery, and security event handling is added in
            // M2 and M4.
            _ => Ok(()),
        }
    }

    /// Handles an HCI ACL packet.
    ///
    /// L2CAP reassembly is added in M3; until then the payload is validated for
    /// size and ignored.
    pub fn handle_acl_data(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        pb: PbFlag,
        data: &[u8],
    ) -> Result<(), Error> {
        self.now = now;
        let _ = (handle, pb);
        if data.len() > ACL_MTU {
            return Err(Error::BufferTooSmall);
        }
        Ok(())
    }

    /// Expires all timers that have reached their deadline.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.now = now;
        let Some(in_flight) = self.in_flight else {
            return;
        };
        if !Instant::reached(now, in_flight.deadline) {
            return;
        }

        self.in_flight = None;
        match in_flight.context {
            CommandContext::HciInit(stage) => self.fail_init(stage, Status::HOST_TIMEOUT),
        }
    }

    // ---- egress ----

    /// Returns the next active timer deadline, if any.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.in_flight.as_ref().map(|in_flight| in_flight.deadline)
    }

    /// Returns the next HCI command to send, if a command slot and controller
    /// credit are available.
    pub fn poll_command(&mut self) -> Option<Command> {
        if self.in_flight.is_some() || self.hci.command_credits == 0 {
            return None;
        }

        let queued = self.commands.pop_front()?;
        self.hci.command_credits -= 1;
        self.in_flight = Some(InFlight {
            opcode: queued.command.opcode(),
            context: queued.context,
            deadline: self.now.wrapping_add(self.config.command_timeout),
        });
        Some(queued.command)
    }

    /// Returns the next ACL fragment to send, if controller ACL credit is
    /// available.
    ///
    /// `out` must have room for the next fragment; see
    /// [`Self::max_acl_fragment`]. If the queued message is larger than `out`,
    /// it is split and subsequent fragments use [`PbFlag::Continuing`].
    pub fn poll_acl<'a>(&'a mut self, out: &'a mut [u8]) -> Option<AclTx<'a>> {
        if self.hci.acl_total_packets == 0 || self.hci.acl_outstanding >= self.hci.acl_total_packets
        {
            return None;
        }

        let max = self.max_acl_fragment().min(out.len());
        if max == 0 {
            return None;
        }

        let pending = self.acl_tx.queue.front_mut()?;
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
            self.acl_tx.queue.pop_front();
        }
        self.hci.acl_outstanding = self.hci.acl_outstanding.saturating_add(1);

        Some(AclTx {
            handle,
            pb,
            data: &out[..len],
        })
    }

    /// Returns the next application event.
    pub fn poll_event(&mut self) -> Option<Event<'_>> {
        let event = self.events.pop_front()?;
        Some(event.to_event())
    }

    /// Returns the current maximum ACL fragment size.
    pub fn max_acl_fragment(&self) -> usize {
        let runtime = if self.hci.acl_mtu == 0 {
            ACL_MTU
        } else {
            usize::from(self.hci.acl_mtu)
        };
        runtime.min(ACL_MTU)
    }

    // ---- state accessors ----

    /// Returns whether initialization completed successfully.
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
    pub const fn controller_acl_mtu(&self) -> u16 {
        self.hci.acl_mtu
    }

    /// Returns the HCI command credits currently reported by the controller.
    pub const fn command_credits(&self) -> u8 {
        self.hci.command_credits
    }

    /// Returns the number of ACL fragments awaiting a completion event.
    pub const fn outstanding_acl_packets(&self) -> u16 {
        self.hci.acl_outstanding
    }

    /// Returns the local supported LMP features once they have been read.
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
    pub const fn events_dropped(&self) -> u32 {
        self.events_dropped
    }

    // ---- internals ----

    fn enqueue_command(&mut self, context: CommandContext, command: Command) -> Result<(), Error> {
        self.commands
            .push_back(QueuedCommand { context, command })
            .map_err(|_| Error::NoResources)
    }

    /// Queues a raw ACL payload for transmission.
    ///
    /// This is a low-level API used by L2CAP and by adapters/tests. Higher-level
    /// code should normally use the L2CAP or profile APIs. The payload is split
    /// according to [`Self::max_acl_fragment`] when polled.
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

    fn push_event(&mut self, event: EventMeta) {
        if self.events.push_back(event).is_err() {
            self.events_dropped = self.events_dropped.saturating_add(1);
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
            InitStage::SetControllerToHostFlowControl | InitStage::HostBufferSize => {
                self.config.controller_to_host_flow_control
            }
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
                Command::SetControllerToHostFlowControl(0x01)
            }
            InitStage::HostBufferSize => {
                let max_mtu = ACL_MTU.min(usize::from(u16::MAX)) as u16;
                Command::HostBufferSize {
                    acl_mtu: self.config.host_acl_mtu.min(max_mtu),
                    sco_mtu: 0,
                    acl_packets: self.config.host_acl_packets,
                    sco_packets: 0,
                }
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
                self.hci.acl_total_packets = u16::from_le_bytes([bytes[3], bytes[4]]);
            }
            InitStage::ReadLocalSupportedFeatures => {
                let bytes = payload.get(..8).ok_or(Error::Malformed)?;
                self.hci.local_features.copy_from_slice(bytes);
            }
            _ => {}
        }

        Ok(())
    }

    fn tolerate_init_error(stage: InitStage, status: Status) -> bool {
        stage.is_optional() && matches!(status.raw(), 0x01 | 0x0c | 0x11 | 0x12)
    }

    fn fail_init(&mut self, stage: InitStage, status: Status) {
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
    acl_total_packets: u16,
    acl_outstanding: u16,
    command_credits: u8,
    local_version: Option<LocalVersion>,
    local_features: [u8; 8],
}

impl HciState {
    const fn new() -> Self {
        Self {
            bd_addr: BdAddr::NULL,
            has_bd_addr: false,
            acl_mtu: 0,
            acl_total_packets: 0,
            acl_outstanding: 0,
            // The host starts with one command credit until the controller
            // reports the real value.
            command_credits: 1,
            local_version: None,
            local_features: [0; 8],
        }
    }
}

struct AclTxState<const ACL_MTU: usize> {
    queue: Deque<PendingAcl<ACL_MTU>, MAX_PENDING_ACL>,
}

impl<const ACL_MTU: usize> AclTxState<ACL_MTU> {
    const fn new() -> Self {
        Self {
            queue: Deque::new(),
        }
    }
}

struct PendingAcl<const ACL_MTU: usize> {
    handle: ConnHandle,
    pb: PbFlag,
    data: Vec<u8, ACL_MTU>,
    offset: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EventMeta {
    Ready { bd_addr: BdAddr, acl_mtu: u16 },
    InitFailed { stage: InitStage, status: Status },
    HardwareError { code: u8 },
    DataBufferOverflow { link_type: u8 },
    FlushOccurred { handle: ConnHandle },
}

impl EventMeta {
    fn to_event(self) -> Event<'static> {
        match self {
            Self::Ready { bd_addr, acl_mtu } => Event::Ready { bd_addr, acl_mtu },
            Self::InitFailed { stage, status } => Event::InitFailed { stage, status },
            Self::HardwareError { code } => Event::HardwareError { code },
            Self::DataBufferOverflow { link_type } => Event::DataBufferOverflow { link_type },
            Self::FlushOccurred { handle } => Event::FlushOccurred { handle },
        }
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
