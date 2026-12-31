//! The HID host facade.
//!
//! One [`HidHost`] tracks up to `DEVICES` ACL links. Each link discovers the
//! peer's HID service over SDP, opens the control and interrupt channels, and
//! exposes report traffic to the application. All state is bounded by the
//! const generics: the number of links, one report, one report descriptor, and
//! the queued actions, events, and outgoing messages.

use bt_core::{debug, info, warn};

use bt_core::collections::{Deque, Vec};

use bt_classic_core::{
    ChannelDirection, ChannelId, ConnectionResult, CoreEventHandler, DefaultHost, Event, HostOps,
    L2capAction, L2capEvent, LinkEvent, OwnerId, Psm, Registrar, SdpEvent, SecurityState, Timeline,
    sdp::SDP_PSM, sdp::SdpProbe, sdp::SdpProbeOutcome,
};
use bt_core::{BdAddr, ConnHandle, Error as CoreError, Instant, Status};

use crate::common::{OutMessage, QueuedAction, QueuedEvent, UntrackedSecurity};
use crate::error::Error;
use crate::hidp::{self, HandshakeStatus, Message, Protocol, ReportType};
use crate::profile::{
    CONTROL_CHANNEL_PSM, HidChannels, HidEvent, HidHostConfig, HidState, INTERRUPT_CHANNEL_PSM,
};
use crate::sdp::{self as hid_sdp, RecordInfo};

const MAX_PENDING_REQUESTS: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PendingRequest {
    GetReport {
        report_type: ReportType,
        report_id: u8,
    },
    SetReport {
        report_type: ReportType,
        report_id: u8,
    },
    SetProtocol(Protocol),
    SetIdle(u8),
    GetProtocol,
    GetIdle,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChannelKind {
    Control,
    Interrupt,
}

struct HostLink<const DESCRIPTOR: usize> {
    handle: ConnHandle,
    addr: Option<BdAddr>,
    state: HidState,
    connect_requested: bool,
    security: SecurityState,
    awaiting_security: bool,
    control: Option<ChannelId>,
    interrupt: Option<ChannelId>,
    mtu: u16,
    discovery: SdpProbe<RecordInfo>,
    info: Option<RecordInfo>,
    descriptor: Vec<u8, DESCRIPTOR>,
    report_ids: bool,
    protocol: Protocol,
    idle: u8,
    desired_protocol: Option<Protocol>,
    pending: Deque<PendingRequest, MAX_PENDING_REQUESTS>,
    deadline: Option<Instant>,
    connected_emitted: bool,
}

impl<const DESCRIPTOR: usize> HostLink<DESCRIPTOR> {
    fn new(handle: ConnHandle, config: &HidHostConfig) -> Self {
        Self {
            handle,
            addr: None,
            state: HidState::WaitingForLink,
            connect_requested: false,
            security: SecurityState::NONE,
            awaiting_security: false,
            control: None,
            interrupt: None,
            mtu: 0,
            discovery: hid_sdp::discovery().with_max_bytes(config.sdp_max_bytes),
            info: None,
            descriptor: Vec::new(),
            report_ids: config.report_ids.unwrap_or(false),
            protocol: Protocol::Report,
            idle: 0,
            desired_protocol: config.protocol,
            pending: Deque::new(),
            deadline: None,
            connected_emitted: false,
        }
    }

    fn reset_connection(&mut self) {
        self.control = None;
        self.interrupt = None;
        self.mtu = 0;
        // The device starts every HID connection in report protocol.
        self.protocol = Protocol::Report;
        self.idle = 0;
        self.pending.clear();
        self.deadline = None;
        self.connected_emitted = false;
        self.state = HidState::Idle;
    }

    fn connected(&self) -> Option<HidChannels> {
        Some(HidChannels {
            control: self.control?,
            interrupt: self.interrupt?,
        })
    }

    fn channel(&self, cid: ChannelId) -> Option<ChannelKind> {
        if self.control == Some(cid) {
            Some(ChannelKind::Control)
        } else if self.interrupt == Some(cid) {
            Some(ChannelKind::Interrupt)
        } else {
            None
        }
    }

    fn report_ids_active(&self) -> bool {
        self.report_ids && self.protocol == Protocol::Report
    }

    fn set_deadline(&mut self, now: Instant, timeout: bt_core::Duration) {
        self.deadline = Some(now.wrapping_add(timeout));
    }
}

/// A sans-IO HID host facade.
///
/// `DEVICES` bounds the number of tracked ACL links, `REPORT` bounds one HIDP
/// message, `DESCRIPTOR` bounds a copied report descriptor, and `ACTIONS`,
/// `EVENTS`, and `OUT` bound the queued actions, events, and outgoing
/// messages.
///
/// The facade remembers the security of as many other ACL links as `DefaultHost`
/// can have. On a larger host, a `connect` on a further link waits for the next
/// security event of that link, and a channel that the peer asks for there is
/// refused until then.
pub struct HidHost<
    const DEVICES: usize = 4,
    const REPORT: usize = 256,
    const DESCRIPTOR: usize = 256,
    const ACTIONS: usize = 8,
    const EVENTS: usize = 8,
    const OUT: usize = 4,
> {
    config: HidHostConfig,
    links: Vec<HostLink<DESCRIPTOR>, DEVICES>,
    untracked_security: UntrackedSecurity<{ DefaultHost::CONNECTION_CAPACITY }>,
    actions: Deque<QueuedAction, ACTIONS>,
    events: Deque<QueuedEvent<REPORT>, EVENTS>,
    out: Deque<OutMessage<REPORT>, OUT>,
    current_out: Option<OutMessage<REPORT>>,
    current_event: Option<QueuedEvent<REPORT>>,
    now: Instant,
    events_dropped: u32,
    protocol_errors: u32,
}

impl<
    const DEVICES: usize,
    const REPORT: usize,
    const DESCRIPTOR: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> bt_classic_core::ActionSource for HidHost<DEVICES, REPORT, DESCRIPTOR, ACTIONS, EVENTS, OUT>
{
    type Action<'a>
        = L2capAction<'a>
    where
        Self: 'a;

    fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        HidHost::poll_action(self)
    }
}

impl<
    const DEVICES: usize,
    const REPORT: usize,
    const DESCRIPTOR: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> HidHost<DEVICES, REPORT, DESCRIPTOR, ACTIONS, EVENTS, OUT>
{
    /// Creates a host with the given configuration.
    pub fn new(config: HidHostConfig) -> Result<Self, Error> {
        if REPORT < 4 || DESCRIPTOR == 0 {
            return Err(Error::InvalidParameter);
        }
        Ok(Self {
            config,
            links: Vec::new(),
            untracked_security: UntrackedSecurity::new(),
            actions: Deque::new(),
            events: Deque::new(),
            out: Deque::new(),
            current_out: None,
            current_event: None,
            now: Instant::ZERO,
            events_dropped: 0,
            protocol_errors: 0,
        })
    }

    /// Returns the host configuration.
    #[must_use]
    pub const fn config(&self) -> HidHostConfig {
        self.config
    }

    /// Registers both HID PSMs with the configured channel policies.
    ///
    /// Call this after `Event::Ready`. The policies are manual, so the facade
    /// sees every inbound channel request. It accepts the channels of a device on
    /// a link that meets the configured security, also before [`Self::connect`].
    /// The same security applies to outbound connections.
    pub fn register_psms(
        &self,
        stack: &mut impl bt_classic_core::HostOps,
        owner: OwnerId,
    ) -> Result<(), CoreError> {
        stack.register_psm_for(Psm::HID_CONTROL, owner, self.config.control_psm_policy())?;
        stack.register_psm_for(
            Psm::HID_INTERRUPT,
            owner,
            self.config.interrupt_psm_policy(),
        )
    }

    /// Returns the number of tracked links.
    #[must_use]
    pub fn link_count(&self) -> usize {
        self.links.len()
    }

    /// Returns the state of `handle`.
    pub fn state(&self, handle: ConnHandle) -> Option<HidState> {
        self.link(handle).map(|link| link.state)
    }

    /// Returns the HID channels of `handle`.
    pub fn channels(&self, handle: ConnHandle) -> Option<HidChannels> {
        self.link(handle).and_then(HostLink::connected)
    }

    /// Returns whether `handle` has both HID channels open.
    #[must_use]
    pub fn is_connected(&self, handle: ConnHandle) -> bool {
        self.link(handle)
            .is_some_and(|link| link.state == HidState::Connected)
    }

    /// Returns the current protocol of `handle`.
    pub fn protocol(&self, handle: ConnHandle) -> Option<Protocol> {
        self.link(handle).map(|link| link.protocol)
    }

    /// Returns the current idle rate of `handle`.
    pub fn idle(&self, handle: ConnHandle) -> Option<u8> {
        self.link(handle).map(|link| link.idle)
    }

    /// Returns the parsed HID service record of `handle`.
    pub fn record(&self, handle: ConnHandle) -> Option<RecordInfo> {
        self.link(handle).and_then(|link| link.info)
    }

    /// Returns the copied report descriptor of `handle`.
    pub fn report_descriptor(&self, handle: ConnHandle) -> Option<&[u8]> {
        self.link(handle)
            .map(|link| link.descriptor.as_slice())
            .filter(|descriptor| !descriptor.is_empty())
    }

    /// Returns whether `handle` uses report IDs.
    #[must_use]
    pub fn uses_report_ids(&self, handle: ConnHandle) -> bool {
        self.link(handle)
            .is_some_and(|link| link.report_ids_active())
    }

    /// Returns the number of events dropped because the queue was full.
    #[must_use]
    pub const fn events_dropped(&self) -> u32 {
        self.events_dropped
    }

    /// Returns the number of malformed HIDP messages observed.
    #[must_use]
    pub const fn protocol_errors(&self) -> u32 {
        self.protocol_errors
    }

    // ---- Application commands -----------------------------------------

    /// Starts discovery of the HID service on `handle`.
    ///
    /// The ACL link must already be established; an application normally calls
    /// this from the `Event::Connected` handler, or once
    /// [`bt_classic_core::SecurityManager::is_ready`] returns `true`. Discovery
    /// starts as soon as the link meets the configured security.
    ///
    /// Call it for every link, because the host forgets a device when its link
    /// goes down. The channels of a device that connects by itself are accepted
    /// without this call, but the connection and its reports are not passed on.
    pub fn connect(&mut self, now: Instant, handle: ConnHandle) -> Result<(), Error> {
        self.now = now;
        let index = self.link_index_or_insert(handle)?;
        self.links[index].connect_requested = true;
        if !self.security_satisfied(index) {
            self.require_security(index);
            return Ok(());
        }
        if self.links[index].discovery.is_active()
            || self.links[index].connected_emitted
            || (self.links[index].state == HidState::Connecting && self.links[index].info.is_some())
        {
            debug!("hidp", "connect deferred", |line| {
                line.text(if self.links[index].discovery.is_active() {
                    "discovery already active"
                } else {
                    "connection already in progress"
                });
            });
            return Ok(());
        }
        if self.links[index].info.is_some() {
            self.links[index].state = HidState::Connecting;
            return self.begin_connect(index);
        }
        // A reconnect-initiate device may open the channels before discovery
        // completes. Discovery still runs so the record and report IDs are
        // known before the connection is reported to the application.
        self.begin_discovery(index)
    }

    /// Closes both HID channels on `handle`.
    pub fn disconnect(&mut self, now: Instant, handle: ConnHandle) -> Result<(), Error> {
        self.now = now;
        let index = self.link_index(handle).ok_or(Error::NotFound)?;
        let control = self.links[index].control;
        let interrupt = self.links[index].interrupt;
        if control.is_none() && interrupt.is_none() {
            self.links[index].state = HidState::Idle;
            return Ok(());
        }
        self.links[index].state = HidState::Disconnecting;
        if let Some(cid) = control {
            self.push_action(QueuedAction::L2capDisconnect(cid))?;
        }
        if let Some(cid) = interrupt {
            self.push_action(QueuedAction::L2capDisconnect(cid))?;
        }
        Ok(())
    }

    /// Selects the boot or report protocol.
    pub fn set_protocol(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        protocol: Protocol,
    ) -> Result<(), Error> {
        self.now = now;
        let index = self.link_index(handle).ok_or(Error::NotFound)?;
        self.links[index].desired_protocol = Some(protocol);
        if self.links[index].state != HidState::Connected {
            return Ok(());
        }
        self.queue_set_protocol(index, protocol)
    }

    /// Requests one report.
    pub fn get_report(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        report_type: ReportType,
        report_id: u8,
    ) -> Result<(), Error> {
        self.now = now;
        if !report_type.is_report() {
            return Err(Error::InvalidParameter);
        }
        let index = self.connected_index(handle)?;
        let report_ids = self.links[index].report_ids_active().then_some(report_id);
        self.queue_message(
            index,
            ChannelKind::Control,
            Message::GetReport {
                report_type,
                report_id: report_ids,
                host_buffer: None,
            },
            Some(PendingRequest::GetReport {
                report_type,
                report_id,
            }),
        )
    }

    /// Writes one report.
    pub fn set_report(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        report_type: ReportType,
        report_id: u8,
        data: &[u8],
    ) -> Result<(), Error> {
        self.now = now;
        if !report_type.is_report() {
            return Err(Error::InvalidParameter);
        }
        if 2 + data.len() > REPORT {
            return Err(Error::NoResources);
        }
        let index = self.connected_index(handle)?;
        let report_ids = self.links[index].report_ids_active().then_some(report_id);
        self.queue_message(
            index,
            ChannelKind::Control,
            Message::SetReport {
                report_type,
                report_id: report_ids,
                data,
            },
            Some(PendingRequest::SetReport {
                report_type,
                report_id,
            }),
        )
    }

    /// Requests the peer's current protocol.
    pub fn get_protocol(&mut self, now: Instant, handle: ConnHandle) -> Result<(), Error> {
        self.now = now;
        let index = self.connected_index(handle)?;
        self.queue_get_protocol(index)
    }

    /// Requests the peer's idle rate.
    pub fn get_idle(&mut self, now: Instant, handle: ConnHandle) -> Result<(), Error> {
        self.now = now;
        let index = self.connected_index(handle)?;
        self.queue_get_idle(index)
    }

    /// Sets the peer's idle rate in 4 ms units; zero means infinite.
    pub fn set_idle(&mut self, now: Instant, handle: ConnHandle, idle: u8) -> Result<(), Error> {
        self.now = now;
        let index = self.connected_index(handle)?;
        self.queue_message(
            index,
            ChannelKind::Control,
            Message::SetIdle { idle },
            Some(PendingRequest::SetIdle(idle)),
        )
    }

    /// Sends one HID_CONTROL operation.
    pub fn send_control(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        operation: crate::hidp::ControlOperation,
    ) -> Result<(), Error> {
        self.now = now;
        let index = self.connected_index(handle)?;
        self.queue_message(
            index,
            ChannelKind::Control,
            Message::Control(operation),
            None,
        )
    }

    /// Sends VIRTUAL_CABLE_UNPLUG on `handle`.
    pub fn virtual_cable_unplug(&mut self, now: Instant, handle: ConnHandle) -> Result<(), Error> {
        info!(
            "hidp",
            "virtual cable unplug",
            text("asking the device to disconnect")
        );
        self.send_control(
            now,
            handle,
            crate::hidp::ControlOperation::VirtualCableUnplug,
        )
    }

    // ---- Core input ---------------------------------------------------

    /// Handles a core event.
    pub fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error> {
        self.now = now;
        if let Some(link) = event.link() {
            return match link {
                LinkEvent::Connected { handle, addr } => self.on_connected(handle, addr),
                LinkEvent::Disconnected { handle, reason } => self.on_disconnected(handle, reason),
                LinkEvent::SecurityState { handle, state } => self.on_security(handle, state),
                LinkEvent::SecurityRequired {
                    handle,
                    requirements,
                } => {
                    if let Some(index) = self.link_index(handle) {
                        self.links[index].awaiting_security = true;
                    }
                    self.emit(QueuedEvent::SecurityRequired {
                        handle,
                        requirements,
                    });
                    Ok(())
                }
            };
        }
        if let Some(l2cap) = event.l2cap() {
            return match l2cap {
                L2capEvent::Request { handle, cid, psm } => {
                    self.on_channel_request(handle, cid, psm)
                }
                L2capEvent::Opened {
                    handle,
                    cid,
                    psm,
                    mtu,
                    direction,
                } => self.on_channel_opened(handle, cid, psm, mtu, direction),
                L2capEvent::Data { cid, data, .. } => self.on_data(cid, data),
                L2capEvent::Closed {
                    handle,
                    cid,
                    psm,
                    direction,
                    reason,
                } => self.on_channel_closed(handle, cid, psm, direction, reason),
                L2capEvent::TxReady { .. } => Ok(()),
            };
        }
        let Some(sdp) = event.sdp() else {
            return Ok(());
        };
        let handle = match sdp {
            SdpEvent::ServiceRecord { handle, .. }
            | SdpEvent::Complete { handle, .. }
            | SdpEvent::More { handle }
            | SdpEvent::Error { handle, .. } => handle,
        };
        let Some(index) = self.link_index(handle) else {
            return Ok(());
        };
        match sdp {
            SdpEvent::ServiceRecord { .. } => {
                if let Ok(SdpProbeOutcome::Record { attributes, .. }) =
                    self.links[index].discovery.handle_event(event)
                {
                    self.on_sdp_record(index, attributes)?;
                }
                Ok(())
            }
            SdpEvent::More { .. } => {
                let _ = self.links[index].discovery.handle_event(event);
                self.drain_sdp(index)
            }
            SdpEvent::Complete { .. } => {
                let result = self.links[index].discovery.handle_event(event);
                self.drain_sdp(index)?;
                match result {
                    Ok(SdpProbeOutcome::Complete { info, .. }) => {
                        self.links[index].info = Some(info);
                        self.begin_connect(index)
                    }
                    Ok(_) => Ok(()),
                    Err(error) => {
                        let error = Error::from(error);
                        warn!(
                            "hidp",
                            "SDP discovery failed",
                            text("no usable HID service record")
                        );
                        self.links[index].state = HidState::Idle;
                        self.links[index].deadline = None;
                        self.emit(QueuedEvent::Error(error));
                        Err(error)
                    }
                }
            }
            SdpEvent::Error { .. } => {
                if let Err(error) = self.links[index].discovery.handle_event(event) {
                    self.drain_sdp(index)?;
                    let error = Error::from(error);
                    self.links[index].state = HidState::Idle;
                    self.links[index].deadline = None;
                    self.emit(QueuedEvent::Error(error));
                    return Err(error);
                }
                Ok(())
            }
        }
    }

    /// Advances time-based state.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.now = now;
        for index in 0..self.links.len() {
            let Some(deadline) = self.links[index].deadline else {
                continue;
            };
            if !Instant::reached(now, deadline) {
                continue;
            }
            let handle = self.links[index].handle;
            self.links[index].deadline = None;

            if !self.links[index].pending.is_empty() {
                warn!(
                    "hidp",
                    "request timeout",
                    text("clearing the pending requests")
                );
                self.links[index].pending.clear();
                self.emit(QueuedEvent::Error(Error::Timeout));
                continue;
            }

            warn!(
                "hidp",
                "connection timeout",
                text("tearing down the HID channels")
            );
            let was_connected = self.links[index].connected_emitted;
            let control = self.links[index].control;
            let interrupt = self.links[index].interrupt;
            self.links[index].reset_connection();
            self.links[index].discovery.reset();
            if let Some(cid) = control {
                let _ = self.push_action(QueuedAction::L2capDisconnect(cid));
            }
            if let Some(cid) = interrupt {
                let _ = self.push_action(QueuedAction::L2capDisconnect(cid));
            }
            if was_connected {
                self.emit(QueuedEvent::Disconnected {
                    handle,
                    reason: Status::CONNECTION_TIMEOUT,
                });
            }
            self.emit(QueuedEvent::Error(Error::Timeout));
        }
    }

    /// Returns the earliest timer deadline.
    pub fn next_deadline(&self) -> Option<Instant> {
        let mut next: Option<Instant> = None;
        for link in &self.links {
            let Some(deadline) = link.deadline else {
                continue;
            };
            next = Some(match next {
                None => deadline,
                Some(current) if Instant::reached(current, deadline) => deadline,
                Some(current) => current,
            });
        }
        next
    }

    // ---- Polling ------------------------------------------------------

    /// Returns the next action to apply to the core.
    pub fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        self.current_out = None;

        while let Some(action) = self.actions.pop_front() {
            match action {
                QueuedAction::SdpConnect(handle) => {
                    return Some(L2capAction::SdpConnect { handle });
                }
                QueuedAction::SdpSearch(handle) => {
                    let Some(index) = self.link_index(handle) else {
                        continue;
                    };
                    return Some(
                        self.links[index]
                            .discovery
                            .l2cap_action(bt_classic_core::sdp::DiscoveryAction::Search(handle)),
                    );
                }
                QueuedAction::SdpContinue(handle) => {
                    return Some(L2capAction::SdpContinue { handle });
                }
                QueuedAction::SdpDisconnect(handle) => {
                    return Some(L2capAction::SdpDisconnect { handle });
                }
                QueuedAction::L2capConnect {
                    handle,
                    psm,
                    params,
                } => {
                    return Some(L2capAction::Connect {
                        handle,
                        psm,
                        params,
                    });
                }
                QueuedAction::L2capAccept { cid, params } => {
                    return Some(L2capAction::Accept { cid, params });
                }
                QueuedAction::L2capReject { cid, result } => {
                    return Some(L2capAction::Reject { cid, result });
                }
                QueuedAction::L2capDisconnect(cid) => {
                    return Some(L2capAction::Disconnect { cid });
                }
            }
        }

        if let Some(message) = self.out.pop_front() {
            self.current_out = Some(message);
            let message = self.current_out.as_ref()?;
            return Some(L2capAction::Send {
                cid: message.cid,
                data: message.as_slice(),
            });
        }

        None
    }

    /// Returns the next application event.
    pub fn poll_event(&mut self) -> Option<HidEvent<'_>> {
        self.current_event = None;
        let event = self.events.pop_front()?;
        self.current_event = Some(event);
        let event = self.current_event.as_ref()?;
        Some(match event {
            QueuedEvent::Connected { handle, channels } => HidEvent::Connected {
                handle: *handle,
                channels: *channels,
            },
            QueuedEvent::InputReport {
                handle,
                report_type,
                report_id,
                data,
            } => HidEvent::InputReport {
                handle: *handle,
                report_type: *report_type,
                report_id: *report_id,
                data: data.as_slice(),
            },
            QueuedEvent::OutputReport {
                handle,
                report_id,
                data,
            } => HidEvent::OutputReport {
                handle: *handle,
                report_id: *report_id,
                data: data.as_slice(),
            },
            QueuedEvent::FeatureReport {
                handle,
                report_id,
                data,
            } => HidEvent::FeatureReport {
                handle: *handle,
                report_id: *report_id,
                data: data.as_slice(),
            },
            QueuedEvent::ReportRequest { handle, request } => HidEvent::ReportRequest {
                handle: *handle,
                request: *request,
            },
            QueuedEvent::Handshake { handle, status } => HidEvent::Handshake {
                handle: *handle,
                status: *status,
            },
            QueuedEvent::ProtocolChanged { handle, protocol } => HidEvent::ProtocolChanged {
                handle: *handle,
                protocol: *protocol,
            },
            QueuedEvent::IdleChanged { handle, idle } => HidEvent::IdleChanged {
                handle: *handle,
                idle: *idle,
            },
            QueuedEvent::VirtualCableUnplug { handle } => {
                HidEvent::VirtualCableUnplug { handle: *handle }
            }
            QueuedEvent::Disconnected { handle, reason } => HidEvent::Disconnected {
                handle: *handle,
                reason: *reason,
            },
            QueuedEvent::SecurityRequired {
                handle,
                requirements,
            } => HidEvent::SecurityRequired {
                handle: *handle,
                requirements: *requirements,
            },
            QueuedEvent::Error(error) => HidEvent::Error(*error),
        })
    }

    // ---- Link handling ------------------------------------------------

    fn link(&self, handle: ConnHandle) -> Option<&HostLink<DESCRIPTOR>> {
        self.links.iter().find(|link| link.handle == handle)
    }

    fn link_index(&self, handle: ConnHandle) -> Option<usize> {
        self.links.iter().position(|link| link.handle == handle)
    }

    fn link_index_or_insert(&mut self, handle: ConnHandle) -> Result<usize, Error> {
        if let Some(index) = self.link_index(handle) {
            return Ok(index);
        }
        if self
            .links
            .push(HostLink::new(handle, &self.config))
            .is_err()
        {
            warn!(
                "hidp",
                "device slot unavailable",
                text("tracked-device table full")
            );
            return Err(Error::NoResources);
        }
        let index = self.links.len() - 1;
        self.links[index].security = self.untracked_security.take(handle);
        Ok(index)
    }

    fn connected_index(&self, handle: ConnHandle) -> Result<usize, Error> {
        let index = self.link_index(handle).ok_or(Error::NotFound)?;
        if self.links[index].state != HidState::Connected {
            return Err(Error::UnexpectedState);
        }
        Ok(index)
    }

    fn on_connected(&mut self, handle: ConnHandle, addr: BdAddr) -> Result<(), Error> {
        // The host facade shares the core event stream with every other
        // profile. Ignore links it did not ask to track; `connect` creates the
        // entry when the application wants HID on a link.
        let Some(index) = self.link_index(handle) else {
            self.untracked_security.link_up(handle);
            return Ok(());
        };
        self.links[index].addr = Some(addr);
        if !self.links[index].connect_requested {
            return Ok(());
        }
        if self.links[index].state != HidState::WaitingForSecurity
            && self.links[index].state != HidState::WaitingForLink
        {
            return Ok(());
        }
        if !self.security_satisfied(index) {
            self.require_security(index);
            return Ok(());
        }
        self.begin_discovery(index)
    }

    fn on_disconnected(&mut self, handle: ConnHandle, reason: Status) -> Result<(), Error> {
        self.untracked_security.remove(handle);
        let Some(index) = self.link_index(handle) else {
            return Ok(());
        };
        let was_connected = self.links[index].connected_emitted;
        // The controller may give this handle to another device next, or a new
        // handle to this one.
        let _ = self.links.swap_remove(index);
        if was_connected {
            self.emit(QueuedEvent::Disconnected { handle, reason });
        }
        Ok(())
    }

    fn on_security(&mut self, handle: ConnHandle, state: SecurityState) -> Result<(), Error> {
        let Some(index) = self.link_index(handle) else {
            self.untracked_security.set(handle, state);
            return Ok(());
        };
        self.links[index].security = state;
        if self.links[index].awaiting_security && self.security_satisfied(index) {
            self.links[index].awaiting_security = false;
            if self.links[index].connect_requested
                && matches!(
                    self.links[index].state,
                    HidState::WaitingForSecurity | HidState::WaitingForLink
                )
            {
                self.begin_discovery(index)?;
            }
        }
        Ok(())
    }

    fn on_channel_request(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
    ) -> Result<(), Error> {
        if psm != CONTROL_CHANNEL_PSM && psm != INTERRUPT_CHANNEL_PSM {
            return Ok(());
        }
        let Ok(index) = self.link_index_or_insert(handle) else {
            return self.push_action(QueuedAction::L2capReject {
                cid,
                result: ConnectionResult::NoResourcesAvailable,
            });
        };
        if !self.security_satisfied(index) {
            warn!(
                "hidp",
                "channel rejected",
                text("security requirements not met")
            );
            self.require_security(index);
            return self.push_action(QueuedAction::L2capReject {
                cid,
                result: ConnectionResult::SecurityBlock,
            });
        }
        let taken = if psm == CONTROL_CHANNEL_PSM {
            self.links[index].control.is_some()
        } else {
            self.links[index].interrupt.is_some()
        };
        if taken {
            return self.push_action(QueuedAction::L2capReject {
                cid,
                result: ConnectionResult::NoResourcesAvailable,
            });
        }
        let params = if psm == CONTROL_CHANNEL_PSM {
            self.config.control_params
        } else {
            self.config.interrupt_params
        };
        if self.links[index].state != HidState::Connected {
            self.links[index].state = HidState::Connecting;
            self.links[index].connect_requested = true;
        }
        self.push_action(QueuedAction::L2capAccept { cid, params })
    }

    fn on_channel_opened(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        mtu: u16,
        direction: ChannelDirection,
    ) -> Result<(), Error> {
        if psm == SDP_PSM {
            if direction != ChannelDirection::Outbound {
                return Ok(());
            }
            let Some(index) = self.link_index(handle) else {
                return Ok(());
            };
            self.links[index]
                .discovery
                .on_channel_opened(handle, cid, psm, direction);
            return self.drain_sdp(index);
        }

        if psm != CONTROL_CHANNEL_PSM && psm != INTERRUPT_CHANNEL_PSM {
            return Ok(());
        }
        let Some(index) = self.link_index(handle) else {
            return Ok(());
        };
        if psm == CONTROL_CHANNEL_PSM {
            self.links[index].control = Some(cid);
        } else {
            self.links[index].interrupt = Some(cid);
        }
        self.links[index].mtu = mtu;
        info!(
            "hidp",
            if psm == CONTROL_CHANNEL_PSM {
                "control channel up"
            } else {
                "interrupt channel up"
            },
            |line| {
                line.u16("cid", cid.raw());
                line.u16("mtu", mtu);
            }
        );
        if matches!(
            self.links[index].state,
            HidState::Idle | HidState::WaitingForLink
        ) {
            self.links[index].state = HidState::Connecting;
            self.links[index].connect_requested = true;
        }

        if psm == CONTROL_CHANNEL_PSM
            && direction == ChannelDirection::Outbound
            && self.links[index].interrupt.is_none()
            && self.links[index].state == HidState::Connecting
        {
            let Some(info) = self.links[index].info else {
                return Err(Error::NotFound);
            };
            self.push_action(QueuedAction::L2capConnect {
                handle,
                psm: info.interrupt_psm,
                params: self.config.interrupt_params,
            })?;
        }

        self.maybe_connected(index)
    }

    fn on_channel_closed(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        direction: ChannelDirection,
        reason: Status,
    ) -> Result<(), Error> {
        for index in 0..self.links.len() {
            if self.links[index].handle != handle {
                continue;
            }
            if self.links[index]
                .discovery
                .on_channel_closed(handle, cid, psm, direction)
                .is_err()
            {
                self.links[index].state = HidState::Idle;
                self.links[index].deadline = None;
                self.emit(QueuedEvent::Error(Error::NotFound));
            }
        }

        let Some(index) = self
            .links
            .iter()
            .position(|link| link.channel(cid).is_some())
        else {
            return Ok(());
        };
        let handle = self.links[index].handle;
        info!(
            "hidp",
            "channel down",
            u16("cid", cid.raw()),
            u8("reason", reason.raw())
        );
        let was_connected = self.links[index].connected_emitted;
        let other = if self.links[index].control == Some(cid) {
            self.links[index].interrupt
        } else {
            self.links[index].control
        };
        self.links[index].reset_connection();
        if let Some(other) = other {
            let _ = self.push_action(QueuedAction::L2capDisconnect(other));
        }
        if was_connected {
            self.emit(QueuedEvent::Disconnected { handle, reason });
        }
        Ok(())
    }

    fn begin_discovery(&mut self, index: usize) -> Result<(), Error> {
        let handle = self.links[index].handle;
        self.links[index]
            .discovery
            .start(handle)
            .map_err(Error::from)?;
        debug!(
            "hidp",
            "SDP discovery started",
            text("searching for the HID service")
        );
        self.links[index].state = HidState::Discovering;
        self.links[index].set_deadline(self.now, self.config.connect_timeout);
        self.drain_sdp(index)
    }

    fn begin_connect(&mut self, index: usize) -> Result<(), Error> {
        let handle = self.links[index].handle;
        let Some(info) = self.links[index].info else {
            return Err(Error::NotFound);
        };
        self.links[index].state = HidState::Connecting;
        self.links[index].set_deadline(self.now, self.config.connect_timeout);
        debug!(
            "hidp",
            "record selected",
            u16("control_psm", info.control_psm),
            u16("interrupt_psm", info.interrupt_psm)
        );

        // A reconnect-initiate device may have opened one or both channels
        // before discovery completed. Open only the missing ones.
        let control = self.links[index].control;
        let interrupt = self.links[index].interrupt;
        if control.is_some() && interrupt.is_some() {
            return self.maybe_connected(index);
        }
        if control.is_some() {
            return self.push_action(QueuedAction::L2capConnect {
                handle,
                psm: info.interrupt_psm,
                params: self.config.interrupt_params,
            });
        }
        self.push_action(QueuedAction::L2capConnect {
            handle,
            psm: info.control_psm,
            params: self.config.control_params,
        })
    }

    fn maybe_connected(&mut self, index: usize) -> Result<(), Error> {
        if self.links[index].state != HidState::Connecting || self.links[index].info.is_none() {
            return Ok(());
        }
        let Some(channels) = self.links[index].connected() else {
            return Ok(());
        };
        let handle = self.links[index].handle;
        self.links[index].state = HidState::Connected;
        self.links[index].connected_emitted = true;
        self.links[index].deadline = None;

        self.emit(QueuedEvent::Connected { handle, channels });

        let desired = self.links[index].desired_protocol.or(self.config.protocol);
        if let Some(protocol) = desired {
            debug!("hidp", "protocol selected", |line| {
                line.text(if protocol == Protocol::Boot {
                    "boot"
                } else {
                    "report"
                });
            });
            self.queue_set_protocol(index, protocol)?;
        } else {
            self.queue_get_protocol(index)?;
        }
        Ok(())
    }

    fn on_sdp_record(
        &mut self,
        index: usize,
        attributes: bt_classic_core::AttributeList<'_>,
    ) -> Result<(), Error> {
        let parsed = hid_sdp::parse_record(attributes);
        if let Ok(info) = parsed {
            if info.usable_for_client() {
                if let Some(descriptor) = hid_sdp::report_descriptor(attributes) {
                    let length = descriptor.len().min(DESCRIPTOR);
                    self.links[index].descriptor.clear();
                    let _ = self.links[index]
                        .descriptor
                        .extend_from_slice(&descriptor[..length]);
                }
                self.links[index].report_ids =
                    self.config.report_ids.unwrap_or(info.uses_report_ids);
                debug!("hidp", "report id framing", |line| {
                    line.bool("report_ids", self.links[index].report_ids);
                    line.text(if self.config.report_ids.is_some() {
                        "configuration override"
                    } else if info.uses_report_ids {
                        "descriptor declares report IDs"
                    } else {
                        "descriptor does not declare report IDs"
                    });
                });
            } else {
                warn!(
                    "hidp",
                    "service record rejected",
                    text("missing a HID channel PSM")
                );
            }
        } else {
            warn!(
                "hidp",
                "service record rejected",
                text("not a usable HID service record")
            );
        }
        Ok(())
    }

    fn drain_sdp(&mut self, index: usize) -> Result<(), Error> {
        while let Some(action) = self.links[index].discovery.pop_action() {
            let queued = match action {
                L2capAction::SdpConnect { handle } => QueuedAction::SdpConnect(handle),
                L2capAction::SdpSearch { handle, .. } => QueuedAction::SdpSearch(handle),
                L2capAction::SdpContinue { handle } => QueuedAction::SdpContinue(handle),
                L2capAction::SdpDisconnect { handle } => QueuedAction::SdpDisconnect(handle),
                _ => continue,
            };
            self.push_action(queued)?;
        }
        Ok(())
    }

    // ---- HIDP ---------------------------------------------------------

    fn on_data(&mut self, cid: ChannelId, packet: &[u8]) -> Result<(), Error> {
        let Some(index) = self
            .links
            .iter()
            .position(|link| link.channel(cid).is_some())
        else {
            return Ok(());
        };
        // HIDP does not signal report IDs on the wire. A device may send an
        // input report as soon as its channels open, before SDP discovery has
        // told us whether the descriptor declares report IDs. Dropping those
        // reports is preferable to handing the application misparsed bytes.
        if self.links[index].info.is_none() {
            debug!(
                "hidp",
                "report dropped",
                text("before SDP discovery completes")
            );
            return Ok(());
        }
        let kind = self.links[index].channel(cid).ok_or(Error::NotFound)?;
        let report_ids = self.links[index].report_ids_active();
        let message = match hidp::parse(packet, report_ids) {
            Ok(message) => message,
            Err(error) => {
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                warn!("hidp", "message dropped", text("malformed HIDP message"));
                self.emit(QueuedEvent::Error(error));
                return Ok(());
            }
        };
        let handle = self.links[index].handle;

        match message {
            Message::Handshake(status) => self.on_handshake(index, handle, status),
            Message::Control(operation) => {
                if operation == crate::hidp::ControlOperation::VirtualCableUnplug {
                    self.emit(QueuedEvent::VirtualCableUnplug { handle });
                }
                Ok(())
            }
            Message::Data {
                report_type,
                report_id,
                data,
            } => self.on_report(index, handle, report_type, report_id, data),
            Message::Unsupported { .. } => {
                if kind == ChannelKind::Control {
                    self.send_handshake(index, HandshakeStatus::UnsupportedRequest)
                } else {
                    self.emit(QueuedEvent::Error(Error::Unsupported));
                    Ok(())
                }
            }
            Message::GetReport { .. }
            | Message::SetReport { .. }
            | Message::GetProtocol
            | Message::SetProtocol(_)
            | Message::GetIdle
            | Message::SetIdle { .. } => {
                // These are host-to-device transactions. A host that receives
                // one cannot serve it.
                if kind == ChannelKind::Control {
                    self.send_handshake(index, HandshakeStatus::UnsupportedRequest)
                } else {
                    Ok(())
                }
            }
        }
    }

    fn on_handshake(
        &mut self,
        index: usize,
        handle: ConnHandle,
        status: HandshakeStatus,
    ) -> Result<(), Error> {
        let request = self.links[index].pending.pop_front();
        self.links[index].deadline = if self.links[index].pending.is_empty() {
            None
        } else {
            Some(self.now.wrapping_add(self.config.response_timeout))
        };

        self.emit(QueuedEvent::Handshake { handle, status });

        if status == HandshakeStatus::Success {
            if let Some(request) = request {
                match request {
                    PendingRequest::SetProtocol(protocol) => {
                        self.links[index].protocol = protocol;
                        self.links[index].desired_protocol = Some(protocol);
                        self.emit(QueuedEvent::ProtocolChanged { handle, protocol });
                    }
                    PendingRequest::SetIdle(idle) => {
                        self.links[index].idle = idle;
                        self.emit(QueuedEvent::IdleChanged { handle, idle });
                    }
                    _ => {}
                }
            }
        } else {
            warn!(
                "hidp",
                "request rejected by device",
                u8("status", status.as_raw())
            );
        }
        Ok(())
    }

    fn on_report(
        &mut self,
        index: usize,
        handle: ConnHandle,
        report_type: ReportType,
        report_id: Option<u8>,
        data: &[u8],
    ) -> Result<(), Error> {
        let report_id = report_id.unwrap_or(0);

        if report_type == ReportType::Other {
            return self.on_other_data(index, handle, data);
        }

        if matches!(
            self.links[index].pending.front(),
            Some(PendingRequest::GetReport {
                report_type: expected,
                ..
            }) if *expected == report_type
        ) {
            self.links[index].pending.pop_front();
            self.links[index].deadline = if self.links[index].pending.is_empty() {
                None
            } else {
                Some(self.now.wrapping_add(self.config.response_timeout))
            };
        }

        self.queue_report_event(handle, report_type, report_id, data);
        Ok(())
    }

    fn on_other_data(
        &mut self,
        index: usize,
        handle: ConnHandle,
        data: &[u8],
    ) -> Result<(), Error> {
        let pending = self.links[index].pending.front().copied();
        match pending {
            Some(PendingRequest::GetProtocol) => {
                self.links[index].pending.pop_front();
                let protocol = data
                    .first()
                    .and_then(|raw| Protocol::from_raw(*raw))
                    .ok_or(Error::Malformed)?;
                self.links[index].protocol = protocol;
                self.links[index].deadline = if self.links[index].pending.is_empty() {
                    None
                } else {
                    Some(self.now.wrapping_add(self.config.response_timeout))
                };
                self.emit(QueuedEvent::ProtocolChanged { handle, protocol });
                Ok(())
            }
            Some(PendingRequest::GetIdle) => {
                self.links[index].pending.pop_front();
                let idle = *data.first().ok_or(Error::Malformed)?;
                self.links[index].idle = idle;
                self.links[index].deadline = if self.links[index].pending.is_empty() {
                    None
                } else {
                    Some(self.now.wrapping_add(self.config.response_timeout))
                };
                self.emit(QueuedEvent::IdleChanged { handle, idle });
                Ok(())
            }
            _ => {
                self.emit(QueuedEvent::Error(Error::UnexpectedState));
                Ok(())
            }
        }
    }

    fn queue_report_event(
        &mut self,
        handle: ConnHandle,
        report_type: ReportType,
        report_id: u8,
        data: &[u8],
    ) {
        let mut copy = Vec::new();
        if copy.extend_from_slice(data).is_err() {
            self.emit(QueuedEvent::Error(Error::NoResources));
            return;
        }
        let event = match report_type {
            ReportType::Input | ReportType::Other => QueuedEvent::InputReport {
                handle,
                report_type,
                report_id,
                data: copy,
            },
            ReportType::Output => QueuedEvent::OutputReport {
                handle,
                report_id,
                data: copy,
            },
            ReportType::Feature => QueuedEvent::FeatureReport {
                handle,
                report_id,
                data: copy,
            },
        };
        self.emit(event);
    }

    fn queue_get_protocol(&mut self, index: usize) -> Result<(), Error> {
        self.queue_message(
            index,
            ChannelKind::Control,
            Message::GetProtocol,
            Some(PendingRequest::GetProtocol),
        )
    }

    fn queue_get_idle(&mut self, index: usize) -> Result<(), Error> {
        self.queue_message(
            index,
            ChannelKind::Control,
            Message::GetIdle,
            Some(PendingRequest::GetIdle),
        )
    }

    fn queue_set_protocol(&mut self, index: usize, protocol: Protocol) -> Result<(), Error> {
        self.queue_message(
            index,
            ChannelKind::Control,
            Message::SetProtocol(protocol),
            Some(PendingRequest::SetProtocol(protocol)),
        )
    }

    fn send_handshake(&mut self, index: usize, status: HandshakeStatus) -> Result<(), Error> {
        self.queue_message(
            index,
            ChannelKind::Control,
            Message::Handshake(status),
            None,
        )
    }

    fn queue_message(
        &mut self,
        index: usize,
        kind: ChannelKind,
        message: Message<'_>,
        pending: Option<PendingRequest>,
    ) -> Result<(), Error> {
        let Some(cid) = self.channel_id(index, kind) else {
            return Err(Error::UnexpectedState);
        };
        if pending.is_some() && self.links[index].pending.is_full() {
            return Err(Error::NoResources);
        }
        if self.out.is_full() {
            return Err(Error::WouldBlock);
        }
        let mut buffer = [0u8; REPORT];
        let len = message.encode(&mut buffer)?;
        self.out
            .push_back(OutMessage::new(cid, &buffer[..len])?)
            .map_err(|_| Error::WouldBlock)?;
        if let Some(pending) = pending {
            self.links[index]
                .pending
                .push_back(pending)
                .map_err(|_| Error::NoResources)?;
            self.links[index].set_deadline(self.now, self.config.response_timeout);
        }
        Ok(())
    }

    fn channel_id(&self, index: usize, kind: ChannelKind) -> Option<ChannelId> {
        match kind {
            ChannelKind::Control => self.links[index].control,
            ChannelKind::Interrupt => self.links[index].interrupt,
        }
    }

    // ---- Helpers ------------------------------------------------------

    fn security_satisfied(&self, index: usize) -> bool {
        match self.config.security {
            Some(requirements) => requirements.is_satisfied_by(self.links[index].security),
            None => true,
        }
    }

    fn require_security(&mut self, index: usize) {
        let handle = self.links[index].handle;
        self.links[index].state = HidState::WaitingForSecurity;
        if self.links[index].awaiting_security {
            return;
        }
        warn!(
            "hidp",
            "security required",
            text("waiting for authenticated and encrypted link")
        );
        self.links[index].awaiting_security = true;
        if let Some(requirements) = self.config.security {
            self.emit(QueuedEvent::SecurityRequired {
                handle,
                requirements,
            });
        }
    }

    fn push_action(&mut self, action: QueuedAction) -> Result<(), Error> {
        self.actions
            .push_back(action)
            .map_err(|_| Error::NoResources)
    }

    fn emit(&mut self, event: QueuedEvent<REPORT>) {
        if self.events.push_back(event).is_err() {
            self.events_dropped = self.events_dropped.saturating_add(1);
            warn!("hidp", "event dropped", text("event queue full"));
        }
    }
}

/// A HID host with the default capacities.
pub type DefaultHidHost = HidHost<4, 256, 256, 8, 8, 4>;

impl<
    const DEVICES: usize,
    const REPORT: usize,
    const DESCRIPTOR: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> CoreEventHandler for HidHost<DEVICES, REPORT, DESCRIPTOR, ACTIONS, EVENTS, OUT>
{
    type Error = Error;

    fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Self::Error> {
        HidHost::handle_core_event(self, now, event)
    }
}

impl<
    const DEVICES: usize,
    const REPORT: usize,
    const DESCRIPTOR: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> Registrar for HidHost<DEVICES, REPORT, DESCRIPTOR, ACTIONS, EVENTS, OUT>
{
    fn register<S: HostOps>(&self, stack: &mut S, owner: OwnerId) -> Result<(), Error> {
        self.register_psms(stack, owner).map_err(Error::Core)
    }
}

impl<
    const DEVICES: usize,
    const REPORT: usize,
    const DESCRIPTOR: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> Timeline for HidHost<DEVICES, REPORT, DESCRIPTOR, ACTIONS, EVENTS, OUT>
{
    fn handle_timeout(&mut self, now: Instant) {
        HidHost::handle_timeout(self, now);
    }

    fn next_deadline(&self) -> Option<Instant> {
        HidHost::next_deadline(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sdp::{HIDP_UUID, HUMAN_INTERFACE_DEVICE};
    use bt_classic_core::{
        AttributeList, EncryptionEnabled, SecurityRequirements,
        sdp::ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST, sdp::PROTOCOL_DESCRIPTOR_LIST,
        sdp::SERVICE_CLASS_ID_LIST, sdp::Value,
    };
    use bt_core::{Role, well_known};

    fn push_attribute(buffer: &mut [u8], mut len: usize, id: u16, value: Value<'_>) -> usize {
        buffer[len] = 0x09;
        buffer[len + 1..len + 3].copy_from_slice(&id.to_be_bytes());
        len += 3;
        len += value.encode(&mut buffer[len..]).unwrap();
        len
    }

    fn hid_attributes(buffer: &mut [u8]) -> usize {
        let class_ids = [Value::Uuid(HUMAN_INTERFACE_DEVICE)];
        let control_l2cap = [
            Value::Uuid(well_known::L2CAP),
            Value::Uint16(CONTROL_CHANNEL_PSM),
        ];
        let hidp = [Value::Uuid(HIDP_UUID)];
        let protocols = [Value::Sequence(&control_l2cap), Value::Sequence(&hidp)];
        let interrupt_l2cap = [
            Value::Uuid(well_known::L2CAP),
            Value::Uint16(INTERRUPT_CHANNEL_PSM),
        ];
        let interrupt_protocols = [Value::Sequence(&interrupt_l2cap), Value::Sequence(&hidp)];
        let additional = [Value::Sequence(&interrupt_protocols)];

        let mut len = push_attribute(
            buffer,
            0,
            SERVICE_CLASS_ID_LIST,
            Value::Sequence(&class_ids),
        );
        len = push_attribute(
            buffer,
            len,
            PROTOCOL_DESCRIPTOR_LIST,
            Value::Sequence(&protocols),
        );
        push_attribute(
            buffer,
            len,
            ADDITIONAL_PROTOCOL_DESCRIPTOR_LIST,
            Value::Sequence(&additional),
        )
    }

    type TestHost = HidHost<1, 64, 128, 8, 8, 4>;

    const HANDLE: ConnHandle = match ConnHandle::new(1) {
        Some(handle) => handle,
        None => panic!("constant handle must fit"),
    };

    const SECURE: SecurityState = SecurityState {
        authenticated: true,
        encryption: EncryptionEnabled::OnAesCcm,
        key_size: 16,
        ..SecurityState::NONE
    };

    fn link_up(host: &mut TestHost, handle: ConnHandle) {
        host.handle_core_event(
            Instant::ZERO,
            &Event::Connected {
                handle,
                addr: BdAddr::NULL,
                role: Role::Central,
                encryption: EncryptionEnabled::Off,
            },
        )
        .unwrap();
    }

    fn link_secured(host: &mut TestHost, handle: ConnHandle) {
        host.handle_core_event(
            Instant::ZERO,
            &Event::EncryptionChanged {
                handle,
                status: Status::SUCCESS,
                encryption: SECURE.encryption,
                key_size: Some(SECURE.key_size),
                security: SECURE,
            },
        )
        .unwrap();
    }

    fn link_down(host: &mut TestHost, handle: ConnHandle) {
        host.handle_core_event(
            Instant::ZERO,
            &Event::Disconnected {
                handle,
                addr: BdAddr::NULL,
                reason: Status::REMOTE_USER_TERMINATED_CONNECTION,
            },
        )
        .unwrap();
    }

    /// Connects and reads the record of the device.
    fn discover(host: &mut TestHost) {
        host.connect(Instant::ZERO, HANDLE).unwrap();
        let mut attributes = [0u8; 256];
        let len = hid_attributes(&mut attributes);
        for event in [
            Event::L2capChannelOpened {
                handle: HANDLE,
                cid: ChannelId::new(0x40).unwrap(),
                psm: bt_classic_core::sdp::SDP_PSM,
                mtu: 672,
                direction: ChannelDirection::Outbound,
            },
            Event::SdpServiceRecord {
                handle: HANDLE,
                record_handle: 1,
                attributes: AttributeList::new(&attributes[..len]),
            },
            Event::SdpComplete {
                handle: HANDLE,
                total_records: 1,
            },
        ] {
            host.handle_core_event(Instant::ZERO, &event).unwrap();
        }
    }

    #[test]
    fn connect_uses_the_security_a_link_already_has() {
        let mut host = TestHost::new(HidHostConfig::default()).unwrap();
        link_up(&mut host, HANDLE);
        link_secured(&mut host, HANDLE);

        host.connect(Instant::ZERO, HANDLE).unwrap();
        assert!(host.poll_event().is_none());
        assert!(matches!(
            host.poll_action(),
            Some(L2capAction::SdpConnect { handle: HANDLE })
        ));
    }

    #[test]
    fn a_device_can_open_channels_on_a_secure_link_the_host_does_not_use_yet() {
        let mut host = TestHost::new(HidHostConfig::default()).unwrap();
        link_up(&mut host, HANDLE);
        link_secured(&mut host, HANDLE);

        host.handle_core_event(
            Instant::ZERO,
            &Event::L2capChannelRequest {
                handle: HANDLE,
                cid: ChannelId::new(0x40).unwrap(),
                psm: CONTROL_CHANNEL_PSM,
            },
        )
        .unwrap();
        assert!(matches!(
            host.poll_action(),
            Some(L2capAction::Accept { .. })
        ));
    }

    /// Phones come and go, and one is still connected when the keyboard connects.
    #[test]
    fn links_without_hid_do_not_hide_the_security_of_the_hid_link() {
        let mut host = TestHost::new(HidHostConfig::default()).unwrap();
        let phones = DefaultHost::CONNECTION_CAPACITY as u16;
        for raw in 1..=phones {
            let phone = ConnHandle::new(0x100 + raw).unwrap();
            link_up(&mut host, phone);
            link_secured(&mut host, phone);
            if raw < phones {
                link_down(&mut host, phone);
            }
        }
        link_up(&mut host, HANDLE);
        link_secured(&mut host, HANDLE);

        host.connect(Instant::ZERO, HANDLE).unwrap();
        let event = host.poll_event();
        assert!(event.is_none(), "{event:?}");
        assert!(matches!(
            host.poll_action(),
            Some(L2capAction::SdpConnect { handle: HANDLE })
        ));
    }

    #[test]
    fn security_reported_for_an_unused_link_ends_with_the_link() {
        let mut host = TestHost::new(HidHostConfig::default()).unwrap();
        link_up(&mut host, HANDLE);
        link_secured(&mut host, HANDLE);
        link_down(&mut host, HANDLE);

        // The controller may give the next link the same handle.
        link_up(&mut host, HANDLE);
        host.connect(Instant::ZERO, HANDLE).unwrap();
        assert!(matches!(
            host.poll_event(),
            Some(HidEvent::SecurityRequired { handle: HANDLE, .. })
        ));
        assert!(host.poll_action().is_none());
    }

    #[test]
    fn a_device_is_refused_while_the_device_table_is_full() {
        let other = ConnHandle::new(2).unwrap();
        let mut host = TestHost::new(HidHostConfig {
            security: None,
            ..HidHostConfig::default()
        })
        .unwrap();
        link_up(&mut host, HANDLE);
        host.connect(Instant::ZERO, HANDLE).unwrap();
        assert!((0..10_000).any(|_| host.poll_action().is_none()));

        link_up(&mut host, other);
        host.handle_core_event(
            Instant::ZERO,
            &Event::L2capChannelRequest {
                handle: other,
                cid: ChannelId::new(0x40).unwrap(),
                psm: CONTROL_CHANNEL_PSM,
            },
        )
        .unwrap();
        assert!(matches!(
            host.poll_action(),
            Some(L2capAction::Reject {
                result: ConnectionResult::NoResourcesAvailable,
                ..
            })
        ));
    }

    #[test]
    fn the_next_link_starts_without_the_record_of_the_last_device() {
        let mut host = TestHost::new(HidHostConfig {
            security: None,
            ..HidHostConfig::default()
        })
        .unwrap();
        link_up(&mut host, HANDLE);
        discover(&mut host);
        assert!(host.record(HANDLE).is_some());
        assert!((0..10_000).any(|_| host.poll_action().is_none()));

        // Another device comes up with the same handle.
        link_down(&mut host, HANDLE);
        link_up(&mut host, HANDLE);
        host.connect(Instant::ZERO, HANDLE).unwrap();
        assert!(host.record(HANDLE).is_none());
        assert!(matches!(
            host.poll_action(),
            Some(L2capAction::SdpConnect { handle: HANDLE })
        ));
    }

    /// The device goes back to report protocol, and the link stays up.
    #[test]
    fn a_new_connection_starts_in_report_protocol() {
        let mut host = TestHost::new(HidHostConfig {
            security: None,
            protocol: Some(Protocol::Boot),
            ..HidHostConfig::default()
        })
        .unwrap();
        link_up(&mut host, HANDLE);
        discover(&mut host);
        let control = ChannelId::new(0x41).unwrap();
        for (cid, psm) in [
            (control, CONTROL_CHANNEL_PSM),
            (ChannelId::new(0x42).unwrap(), INTERRUPT_CHANNEL_PSM),
        ] {
            let opened = Event::L2capChannelOpened {
                handle: HANDLE,
                cid,
                psm,
                mtu: 672,
                direction: ChannelDirection::Inbound,
            };
            host.handle_core_event(Instant::ZERO, &opened).unwrap();
        }
        host.set_idle(Instant::ZERO, HANDLE, 10).unwrap();
        // The device accepts SET_PROTOCOL(boot) and SET_IDLE(10).
        let success = Event::L2capData {
            handle: HANDLE,
            cid: control,
            data: &[0x00],
        };
        for _ in 0..2 {
            host.handle_core_event(Instant::ZERO, &success).unwrap();
        }
        assert_eq!(host.protocol(HANDLE), Some(Protocol::Boot));
        assert_eq!(host.idle(HANDLE), Some(10));

        let closed = Event::L2capChannelClosed {
            handle: HANDLE,
            cid: control,
            psm: CONTROL_CHANNEL_PSM,
            direction: ChannelDirection::Inbound,
            reason: Status::REMOTE_USER_TERMINATED_CONNECTION,
        };
        host.handle_core_event(Instant::ZERO, &closed).unwrap();
        assert_eq!(host.protocol(HANDLE), Some(Protocol::Report));
        assert_eq!(host.idle(HANDLE), Some(0));
    }

    #[test]
    fn reports_received_before_discovery_are_dropped() {
        // BTstack's HID device sends its first input report as soon as the
        // interrupt channel opens, before SDP discovery completes. Parsing it
        // without the descriptor's report-ID declaration would hand the
        // application misparsed bytes, so such reports are dropped.
        let now = Instant::ZERO;
        let handle = ConnHandle::new(1).unwrap();
        let control = ChannelId::new(0x40).unwrap();
        let interrupt = ChannelId::new(0x41).unwrap();
        let mut host = HidHost::<1, 64, 128, 8, 8, 4>::new(HidHostConfig {
            security: Some(SecurityRequirements::NONE),
            ..HidHostConfig::default()
        })
        .unwrap();

        host.handle_core_event(
            now,
            &Event::Connected {
                handle,
                addr: BdAddr::NULL,
                role: Role::Central,
                encryption: bt_classic_core::EncryptionEnabled::Off,
            },
        )
        .unwrap();
        host.connect(now, handle).unwrap();
        assert!(matches!(
            host.poll_action(),
            Some(L2capAction::SdpConnect { .. })
        ));
        host.handle_core_event(
            now,
            &Event::L2capChannelOpened {
                handle,
                cid: bt_classic_core::ChannelId::new(0x40).unwrap(),
                psm: bt_classic_core::sdp::SDP_PSM,
                mtu: 672,
                direction: ChannelDirection::Outbound,
            },
        )
        .unwrap();
        assert!(matches!(
            host.poll_action(),
            Some(L2capAction::SdpSearch { .. })
        ));

        // A reconnect-initiate device may open both channels before the host
        // has read its service record.
        for (cid, psm) in [
            (control, CONTROL_CHANNEL_PSM),
            (interrupt, INTERRUPT_CHANNEL_PSM),
        ] {
            host.handle_core_event(
                now,
                &Event::L2capChannelOpened {
                    handle,
                    cid,
                    psm,
                    mtu: 64,
                    direction: ChannelDirection::Inbound,
                },
            )
            .unwrap();
        }

        host.handle_core_event(
            now,
            &Event::L2capData {
                handle,
                cid: interrupt,
                data: &[0xa1, 0x04],
            },
        )
        .unwrap();
        assert!(host.poll_event().is_none());
        assert_eq!(host.protocol_errors(), 0);

        let mut attributes = [0u8; 256];
        let len = hid_attributes(&mut attributes);
        host.handle_core_event(
            now,
            &Event::SdpServiceRecord {
                handle,
                record_handle: 1,
                attributes: AttributeList::new(&attributes[..len]),
            },
        )
        .unwrap();
        host.handle_core_event(
            now,
            &Event::SdpComplete {
                handle,
                total_records: 1,
            },
        )
        .unwrap();
        assert!(host.is_connected(handle));
        assert!(matches!(
            host.poll_event(),
            Some(HidEvent::Connected { .. })
        ));

        // Once the record is known, the same report is delivered.
        host.handle_core_event(
            now,
            &Event::L2capData {
                handle,
                cid: interrupt,
                data: &[0xa1, 0x04],
            },
        )
        .unwrap();
        match host.poll_event() {
            Some(HidEvent::InputReport {
                report_type: ReportType::Input,
                report_id: 0,
                data,
                ..
            }) => assert_eq!(data, &[0x04]),
            other => panic!("expected the input report, got {other:?}"),
        }
    }
}
