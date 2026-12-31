//! The HID device facade.
//!
//! A [`HidDevice`] advertises its application-owned service record through SDP,
//! accepts the host's control and interrupt channels, answers HIDP requests
//! from the host's state, and sends input reports supplied by the application.
//! GET_REPORT is surfaced as [`crate::HidEvent::ReportRequest`]; the
//! application answers with [`HidDevice::respond_report`].

use bt_core::{debug, info, warn};

use bt_core::collections::{Deque, Vec};

use bt_classic_core::{
    ChannelDirection, ChannelId, ConnectionResult, CoreEventHandler, DefaultHost, Event, HostOps,
    L2capAction, L2capEvent, LinkEvent, OwnerId, Psm, Registrar, SecurityState, Timeline,
};
use bt_core::{BdAddr, ConnHandle, Error as CoreError, Instant, Status};

use crate::common::{OutMessage, QueuedAction, QueuedEvent, UntrackedSecurity};
use crate::error::Error;
use crate::hidp::{self, ControlOperation, HandshakeStatus, Message, Protocol, ReportType};
use crate::profile::{
    CONTROL_CHANNEL_PSM, HidChannels, HidDeviceConfig, HidEvent, HidReportRequest, HidState,
    INTERRUPT_CHANNEL_PSM,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChannelKind {
    Control,
    Interrupt,
}

/// A sans-IO HID device facade.
///
/// `REPORT` bounds one HIDP message, and `ACTIONS`, `EVENTS`, and `OUT` bound
/// the queued actions, events, and outgoing messages.
///
/// The facade remembers the security of as many other ACL links as `DefaultHost`
/// can have. On a larger host, a `connect` on a further link waits for the next
/// security event of that link, and a channel that the peer asks for there is
/// refused until then.
pub struct HidDevice<
    const REPORT: usize = 256,
    const ACTIONS: usize = 8,
    const EVENTS: usize = 8,
    const OUT: usize = 4,
> {
    config: HidDeviceConfig,
    state: HidState,
    handle: Option<ConnHandle>,
    addr: Option<BdAddr>,
    security: SecurityState,
    untracked_security: UntrackedSecurity<{ DefaultHost::CONNECTION_CAPACITY }>,
    awaiting_security: bool,
    connect_requested: bool,
    control: Option<ChannelId>,
    interrupt: Option<ChannelId>,
    mtu: u16,
    protocol: Protocol,
    idle: u8,
    awaiting_report: Option<HidReportRequest>,
    actions: Deque<QueuedAction, ACTIONS>,
    events: Deque<QueuedEvent<REPORT>, EVENTS>,
    out: Deque<OutMessage<REPORT>, OUT>,
    current_out: Option<OutMessage<REPORT>>,
    current_event: Option<QueuedEvent<REPORT>>,
    now: Instant,
    deadline: Option<Instant>,
    events_dropped: u32,
    protocol_errors: u32,
}

impl<const REPORT: usize, const ACTIONS: usize, const EVENTS: usize, const OUT: usize>
    bt_classic_core::ActionSource for HidDevice<REPORT, ACTIONS, EVENTS, OUT>
{
    type Action<'a>
        = L2capAction<'a>
    where
        Self: 'a;

    fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        HidDevice::poll_action(self)
    }
}

impl<const REPORT: usize, const ACTIONS: usize, const EVENTS: usize, const OUT: usize>
    HidDevice<REPORT, ACTIONS, EVENTS, OUT>
{
    /// Creates a device with the given configuration.
    pub fn new(config: HidDeviceConfig) -> Result<Self, Error> {
        if REPORT < 4 {
            return Err(Error::InvalidParameter);
        }
        Ok(Self {
            config,
            state: HidState::Idle,
            handle: None,
            addr: None,
            security: SecurityState::NONE,
            untracked_security: UntrackedSecurity::new(),
            awaiting_security: false,
            connect_requested: false,
            control: None,
            interrupt: None,
            mtu: 0,
            protocol: config.protocol,
            idle: config.idle,
            awaiting_report: None,
            actions: Deque::new(),
            events: Deque::new(),
            out: Deque::new(),
            current_out: None,
            current_event: None,
            now: Instant::ZERO,
            deadline: None,
            events_dropped: 0,
            protocol_errors: 0,
        })
    }

    /// Returns the device configuration.
    #[must_use]
    pub const fn config(&self) -> HidDeviceConfig {
        self.config
    }

    /// Registers both HID PSMs with the configured channel policies.
    ///
    /// Call this after `Event::Ready`. The policies are manual, so the facade
    /// sees every inbound channel request and accepts it itself.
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

    /// Returns the public state.
    #[must_use]
    pub const fn state(&self) -> HidState {
        self.state
    }

    /// Returns the ACL connection handle.
    pub const fn handle(&self) -> Option<ConnHandle> {
        self.handle
    }

    /// Returns the peer address.
    pub const fn addr(&self) -> Option<BdAddr> {
        self.addr
    }

    /// Returns the control and interrupt channels when both are open.
    pub fn channels(&self) -> Option<HidChannels> {
        Some(HidChannels {
            control: self.control?,
            interrupt: self.interrupt?,
        })
    }

    /// Returns whether both HID channels are open.
    #[must_use]
    pub const fn is_connected(&self) -> bool {
        matches!(self.state, HidState::Connected)
    }

    /// Returns the current protocol.
    #[must_use]
    pub const fn protocol(&self) -> Protocol {
        self.protocol
    }

    /// Returns the current idle rate in 4 ms units.
    #[must_use]
    pub const fn idle(&self) -> u8 {
        self.idle
    }

    /// Returns the pending GET_REPORT request, if the host is waiting.
    pub const fn awaiting_report(&self) -> Option<HidReportRequest> {
        self.awaiting_report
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

    /// Opens both HID channels to a host, supporting reconnect-initiate.
    ///
    /// The ACL link must already be established and reported through
    /// [`bt_classic_core::Event::Connected`]. The host must have bonded to this
    /// device for the connection to be accepted.
    pub fn connect(&mut self, now: Instant, handle: ConnHandle) -> Result<(), Error> {
        self.now = now;
        if let Some(current) = self.handle {
            if current != handle {
                return Err(Error::UnexpectedState);
            }
        } else {
            self.bind(handle);
        }
        if matches!(self.state, HidState::Connected | HidState::Connecting) {
            return Err(Error::UnexpectedState);
        }
        self.connect_requested = true;
        debug!(
            "hidp",
            "reconnect initiate",
            text("application requested the HID channels")
        );
        if !self.security_satisfied() {
            self.require_security();
            return Ok(());
        }
        self.queue_connect(ChannelKind::Control)
    }

    /// Closes both HID channels.
    pub fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        let control = self.control;
        let interrupt = self.interrupt;
        if control.is_none() && interrupt.is_none() {
            self.state = HidState::Idle;
            return Ok(());
        }
        self.state = HidState::Disconnecting;
        if let Some(cid) = control {
            self.push_action(QueuedAction::L2capDisconnect(cid))?;
        }
        if let Some(cid) = interrupt {
            self.push_action(QueuedAction::L2capDisconnect(cid))?;
        }
        Ok(())
    }

    /// Sends one report on the interrupt channel.
    pub fn send_report(
        &mut self,
        now: Instant,
        report_type: ReportType,
        report_id: u8,
        data: &[u8],
    ) -> Result<(), Error> {
        self.now = now;
        if report_type == ReportType::Other {
            return Err(Error::InvalidParameter);
        }
        if 2 + data.len() > REPORT {
            return Err(Error::NoResources);
        }
        if self.state != HidState::Connected {
            return Err(Error::UnexpectedState);
        }
        let report_ids = self.report_ids_active().then_some(report_id);
        self.queue_message(
            ChannelKind::Interrupt,
            Message::Data {
                report_type,
                report_id: report_ids,
                data,
            },
        )
    }

    /// Sends an input report on the interrupt channel.
    pub fn send_input_report(
        &mut self,
        now: Instant,
        report_id: u8,
        data: &[u8],
    ) -> Result<(), Error> {
        self.send_report(now, ReportType::Input, report_id, data)
    }

    /// Answers a [`HidEvent::ReportRequest`] with report data.
    pub fn respond_report(
        &mut self,
        now: Instant,
        report_type: ReportType,
        report_id: u8,
        data: &[u8],
    ) -> Result<(), Error> {
        self.now = now;
        let request = self.awaiting_report.ok_or(Error::UnexpectedState)?;
        if request.report_type != report_type {
            return Err(Error::InvalidParameter);
        }
        if self.report_ids_active() && request.report_id != report_id {
            return Err(Error::InvalidParameter);
        }
        if 2 + data.len() > REPORT {
            return Err(Error::NoResources);
        }
        let report_ids = self.report_ids_active().then_some(report_id);
        self.queue_message(
            ChannelKind::Control,
            Message::Data {
                report_type,
                report_id: report_ids,
                data,
            },
        )?;
        self.awaiting_report = None;
        self.deadline = None;
        Ok(())
    }

    /// Answers a pending [`HidEvent::ReportRequest`] with a handshake.
    pub fn respond_handshake(
        &mut self,
        now: Instant,
        status: HandshakeStatus,
    ) -> Result<(), Error> {
        self.now = now;
        if self.awaiting_report.is_none() {
            return Err(Error::UnexpectedState);
        }
        self.queue_message(ChannelKind::Control, Message::Handshake(status))?;
        self.awaiting_report = None;
        self.deadline = None;
        Ok(())
    }

    /// Sends a HID_CONTROL operation to the host.
    pub fn send_control(&mut self, now: Instant, operation: ControlOperation) -> Result<(), Error> {
        self.now = now;
        if self.state != HidState::Connected {
            return Err(Error::UnexpectedState);
        }
        self.queue_message(ChannelKind::Control, Message::Control(operation))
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
                    if self.handle == Some(handle) {
                        self.awaiting_security = true;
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
                L2capEvent::Closed { cid, reason, .. } => self.on_channel_closed(cid, reason),
                L2capEvent::TxReady { .. } => Ok(()),
            };
        }
        // The device answers SDP searches from its own server; it consumes no
        // SDP client events, so any remaining event is ignored.
        Ok(())
    }

    /// Advances time-based state.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.now = now;
        let Some(deadline) = self.deadline else {
            return;
        };
        if !Instant::reached(now, deadline) {
            return;
        }
        self.deadline = None;
        if self.awaiting_report.take().is_some() {
            warn!(
                "hidp",
                "GET_REPORT timeout",
                text("application did not answer")
            );
            self.emit(QueuedEvent::Error(Error::Timeout));
        }
    }

    /// Returns the next timer deadline.
    pub const fn next_deadline(&self) -> Option<Instant> {
        self.deadline
    }

    // ---- Polling ------------------------------------------------------

    /// Returns the next action to apply to the core.
    pub fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        self.current_out = None;

        while let Some(action) = self.actions.pop_front() {
            match action {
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
                QueuedAction::SdpConnect(_)
                | QueuedAction::SdpSearch(_)
                | QueuedAction::SdpContinue(_)
                | QueuedAction::SdpDisconnect(_) => {}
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

    /// Starts to use the link `handle` with the security reported for it.
    fn bind(&mut self, handle: ConnHandle) {
        if self.handle != Some(handle) {
            self.handle = Some(handle);
            self.security = self.untracked_security.take(handle);
        }
    }

    fn on_connected(&mut self, handle: ConnHandle, addr: BdAddr) -> Result<(), Error> {
        if self.handle != Some(handle) {
            self.untracked_security.link_up(handle);
        }
        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        // Ignore unrelated ACL links. The device binds to a link when the
        // application starts a reconnect or when a HID channel request or
        // channel-open event names it.
        if self.handle.is_none() && !self.connect_requested {
            return Ok(());
        }
        self.bind(handle);
        self.addr = Some(addr);
        if self.state == HidState::Idle {
            self.state = HidState::WaitingForLink;
        }
        if self.connect_requested && self.control.is_none() {
            if !self.security_satisfied() {
                self.require_security();
            } else if self.state != HidState::Connecting {
                self.queue_connect(ChannelKind::Control)?;
            }
        }
        Ok(())
    }

    fn on_disconnected(&mut self, handle: ConnHandle, reason: Status) -> Result<(), Error> {
        self.untracked_security.remove(handle);
        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        let was_connected = self.control.is_some()
            || self.interrupt.is_some()
            || matches!(self.state, HidState::Connected | HidState::Disconnecting);
        self.reset_connection();
        self.handle = None;
        self.addr = None;
        self.security = SecurityState::NONE;
        self.awaiting_security = false;
        self.connect_requested = false;
        if was_connected {
            self.emit(QueuedEvent::Disconnected { handle, reason });
        }
        Ok(())
    }

    fn on_security(&mut self, handle: ConnHandle, state: SecurityState) -> Result<(), Error> {
        if self.handle != Some(handle) {
            self.untracked_security.set(handle, state);
            return Ok(());
        }
        self.security = state;
        if self.awaiting_security && self.security_satisfied() {
            self.awaiting_security = false;
            if self.connect_requested && self.control.is_none() && self.handle.is_some() {
                self.queue_connect(ChannelKind::Control)?;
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
        if self.handle.is_some() && self.handle != Some(handle) {
            return self.push_action(QueuedAction::L2capReject {
                cid,
                result: ConnectionResult::NoResourcesAvailable,
            });
        }
        self.bind(handle);
        if !self.security_satisfied() {
            warn!(
                "hidp",
                "channel rejected",
                text("security requirements not met")
            );
            self.require_security();
            return self.push_action(QueuedAction::L2capReject {
                cid,
                result: ConnectionResult::SecurityBlock,
            });
        }
        let taken = if psm == CONTROL_CHANNEL_PSM {
            self.control.is_some()
        } else {
            self.interrupt.is_some()
        };
        if taken {
            return self.push_action(QueuedAction::L2capReject {
                cid,
                result: ConnectionResult::NoResourcesAvailable,
            });
        }
        if self.state == HidState::Idle || self.state == HidState::WaitingForLink {
            self.state = HidState::Connecting;
        }
        let params = if psm == CONTROL_CHANNEL_PSM {
            self.config.control_params
        } else {
            self.config.interrupt_params
        };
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
        if psm != CONTROL_CHANNEL_PSM && psm != INTERRUPT_CHANNEL_PSM {
            return Ok(());
        }
        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        self.bind(handle);
        if psm == CONTROL_CHANNEL_PSM {
            self.control = Some(cid);
        } else {
            self.interrupt = Some(cid);
        }
        self.mtu = mtu;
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

        if self.connect_requested
            && direction == ChannelDirection::Outbound
            && psm == CONTROL_CHANNEL_PSM
            && self.interrupt.is_none()
        {
            self.queue_connect(ChannelKind::Interrupt)?;
        }

        if let Some(channels) = self.channels()
            && self.state != HidState::Connected
        {
            self.state = HidState::Connected;
            let Some(handle) = self.handle else {
                return Ok(());
            };
            self.emit(QueuedEvent::Connected { handle, channels });
        }
        Ok(())
    }

    fn on_channel_closed(&mut self, cid: ChannelId, reason: Status) -> Result<(), Error> {
        if self.control != Some(cid) && self.interrupt != Some(cid) {
            return Ok(());
        }
        let Some(handle) = self.handle else {
            return Ok(());
        };
        info!(
            "hidp",
            "channel down",
            u16("cid", cid.raw()),
            u8("reason", reason.raw())
        );
        let was_connected = self.control.is_some()
            || self.interrupt.is_some()
            || matches!(self.state, HidState::Connected | HidState::Disconnecting);
        let other = if self.control == Some(cid) {
            self.interrupt
        } else {
            self.control
        };
        self.reset_connection();
        if let Some(other) = other {
            let _ = self.push_action(QueuedAction::L2capDisconnect(other));
        }
        if was_connected {
            self.emit(QueuedEvent::Disconnected { handle, reason });
        }
        Ok(())
    }

    // ---- HIDP ---------------------------------------------------------

    fn on_data(&mut self, cid: ChannelId, packet: &[u8]) -> Result<(), Error> {
        if self.control != Some(cid) && self.interrupt != Some(cid) {
            return Ok(());
        }
        let report_ids = self.report_ids_active();
        let message = match hidp::parse(packet, report_ids) {
            Ok(message) => message,
            Err(error) => {
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                warn!("hidp", "message dropped", |line| {
                    line.text(if self.control == Some(cid) {
                        "malformed control request"
                    } else {
                        "malformed interrupt message"
                    });
                });
                self.emit(QueuedEvent::Error(error));
                // A host that sent a malformed control request waits for a
                // HANDSHAKE. Dropping the request silently makes it wait for
                // its response timeout; answer with the closest status
                // instead. Requests only travel on the control channel.
                if self.control == Some(cid)
                    && let Some(status) = malformed_request_status(packet, error)
                {
                    let _ = self.queue_message(ChannelKind::Control, Message::Handshake(status));
                }
                return Ok(());
            }
        };
        let Some(handle) = self.handle else {
            return Ok(());
        };

        match message {
            Message::Handshake(status) => {
                self.emit(QueuedEvent::Handshake { handle, status });
                Ok(())
            }
            Message::Control(operation) => self.on_control(handle, operation),
            Message::GetReport {
                report_type,
                report_id,
                ..
            } => self.on_get_report(handle, report_type, report_id),
            Message::SetReport {
                report_type,
                report_id,
                data,
            } => self.on_set_report(handle, report_type, report_id.unwrap_or(0), data),
            Message::GetProtocol => {
                let protocol = self.protocol.as_raw();
                self.queue_message(
                    ChannelKind::Control,
                    Message::Data {
                        report_type: ReportType::Other,
                        report_id: None,
                        data: &[protocol],
                    },
                )
            }
            Message::SetProtocol(protocol) => self.on_set_protocol(handle, protocol),
            Message::GetIdle => {
                let idle = self.idle;
                self.queue_message(
                    ChannelKind::Control,
                    Message::Data {
                        report_type: ReportType::Other,
                        report_id: None,
                        data: &[idle],
                    },
                )
            }
            Message::SetIdle { idle } => self.on_set_idle(handle, idle),
            Message::Data {
                report_type,
                report_id,
                data,
            } => {
                let report_id = report_id.unwrap_or(0);
                self.queue_report_event(handle, report_type, report_id, data);
                Ok(())
            }
            Message::Unsupported { .. } => self.queue_message(
                ChannelKind::Control,
                Message::Handshake(HandshakeStatus::UnsupportedRequest),
            ),
        }
    }

    fn on_control(&mut self, handle: ConnHandle, operation: ControlOperation) -> Result<(), Error> {
        match operation {
            ControlOperation::VirtualCableUnplug => {
                info!(
                    "hidp",
                    "virtual cable unplug",
                    text("host asked the device to disconnect")
                );
                self.emit(QueuedEvent::VirtualCableUnplug { handle });
                Ok(())
            }
            ControlOperation::Suspend | ControlOperation::ExitSuspend => Ok(()),
            ControlOperation::Nop
            | ControlOperation::HardReset
            | ControlOperation::SoftReset
            | ControlOperation::Other(_) => self.queue_message(
                ChannelKind::Control,
                Message::Handshake(HandshakeStatus::UnsupportedRequest),
            ),
        }
    }

    fn on_get_report(
        &mut self,
        handle: ConnHandle,
        report_type: ReportType,
        report_id: Option<u8>,
    ) -> Result<(), Error> {
        if !report_type.is_report() {
            return self.queue_message(
                ChannelKind::Control,
                Message::Handshake(HandshakeStatus::InvalidParameter),
            );
        }
        if self.awaiting_report.is_some() {
            warn!(
                "hidp",
                "GET_REPORT rejected",
                text("application has not answered the previous request")
            );
            return self.queue_message(
                ChannelKind::Control,
                Message::Handshake(HandshakeStatus::NotReady),
            );
        }
        let request = HidReportRequest {
            report_type,
            report_id: report_id.unwrap_or(0),
        };
        self.awaiting_report = Some(request);
        self.deadline = Some(self.now.wrapping_add(self.config.response_timeout));
        debug!(
            "hidp",
            "GET_REPORT surfaced",
            text("awaiting the application response")
        );
        self.emit(QueuedEvent::ReportRequest { handle, request });
        Ok(())
    }

    fn on_set_report(
        &mut self,
        handle: ConnHandle,
        report_type: ReportType,
        report_id: u8,
        data: &[u8],
    ) -> Result<(), Error> {
        if !report_type.is_report() {
            return self.queue_message(
                ChannelKind::Control,
                Message::Handshake(HandshakeStatus::InvalidParameter),
            );
        }
        self.queue_report_event(handle, report_type, report_id, data);
        self.queue_message(
            ChannelKind::Control,
            Message::Handshake(HandshakeStatus::Success),
        )
    }

    fn on_set_protocol(&mut self, handle: ConnHandle, protocol: Protocol) -> Result<(), Error> {
        if protocol == Protocol::Boot && !self.config.supports_boot_protocol {
            warn!(
                "hidp",
                "SET_PROTOCOL rejected",
                text("boot protocol not supported")
            );
            return self.queue_message(
                ChannelKind::Control,
                Message::Handshake(HandshakeStatus::InvalidParameter),
            );
        }
        self.protocol = protocol;
        debug!("hidp", "protocol selected", |line| {
            line.text(if protocol == Protocol::Boot {
                "boot"
            } else {
                "report"
            });
            line.bool("report_ids", self.report_ids_active());
        });
        self.emit(QueuedEvent::ProtocolChanged { handle, protocol });
        self.queue_message(
            ChannelKind::Control,
            Message::Handshake(HandshakeStatus::Success),
        )
    }

    fn on_set_idle(&mut self, handle: ConnHandle, idle: u8) -> Result<(), Error> {
        self.idle = idle;
        self.emit(QueuedEvent::IdleChanged { handle, idle });
        self.queue_message(
            ChannelKind::Control,
            Message::Handshake(HandshakeStatus::Success),
        )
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

    fn queue_connect(&mut self, kind: ChannelKind) -> Result<(), Error> {
        let Some(handle) = self.handle else {
            return Err(Error::UnexpectedState);
        };
        let (psm, params) = match kind {
            ChannelKind::Control => (CONTROL_CHANNEL_PSM, self.config.control_params),
            ChannelKind::Interrupt => (INTERRUPT_CHANNEL_PSM, self.config.interrupt_params),
        };
        self.state = HidState::Connecting;
        self.push_action(QueuedAction::L2capConnect {
            handle,
            psm,
            params,
        })
    }

    fn queue_message(&mut self, kind: ChannelKind, message: Message<'_>) -> Result<(), Error> {
        let Some(cid) = self.channel_id(kind) else {
            return Err(Error::UnexpectedState);
        };
        if self.out.is_full() {
            return Err(Error::WouldBlock);
        }
        let mut buffer = [0u8; REPORT];
        let len = message.encode(&mut buffer)?;
        self.out
            .push_back(OutMessage::new(cid, &buffer[..len])?)
            .map_err(|_| Error::WouldBlock)?;
        Ok(())
    }

    fn channel_id(&self, kind: ChannelKind) -> Option<ChannelId> {
        match kind {
            ChannelKind::Control => self.control,
            ChannelKind::Interrupt => self.interrupt,
        }
    }

    fn report_ids_active(&self) -> bool {
        self.config.report_ids && self.protocol == Protocol::Report
    }

    // ---- Helpers ------------------------------------------------------

    fn security_satisfied(&self) -> bool {
        match self.config.security {
            Some(requirements) => requirements.is_satisfied_by(self.security),
            None => true,
        }
    }

    fn require_security(&mut self) {
        self.state = HidState::WaitingForSecurity;
        if self.awaiting_security {
            return;
        }
        warn!(
            "hidp",
            "security required",
            text("waiting for authenticated and encrypted link")
        );
        self.awaiting_security = true;
        if let (Some(handle), Some(requirements)) = (self.handle, self.config.security) {
            self.emit(QueuedEvent::SecurityRequired {
                handle,
                requirements,
            });
        }
    }

    fn reset_connection(&mut self) {
        self.control = None;
        self.interrupt = None;
        self.mtu = 0;
        // Every HID connection starts in the configured protocol, whatever the
        // last host asked for.
        self.protocol = self.config.protocol;
        self.idle = self.config.idle;
        self.awaiting_report = None;
        self.deadline = None;
        self.state = HidState::Idle;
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

/// A HID device with the default capacities.
pub type DefaultHidDevice = HidDevice<256, 8, 8, 4>;

/// Returns the HANDSHAKE a device should send for a malformed request.
///
/// A missing report ID in a descriptor that declares report IDs is reported as
/// `InvalidReportId`; other malformed or invalid requests are
/// `InvalidParameter`. Transactions that do not expect a response (DATA,
/// HANDSHAKE, HID_CONTROL) yield `None`.
fn malformed_request_status(packet: &[u8], error: Error) -> Option<HandshakeStatus> {
    let transaction = packet.first()? >> 4;
    if !matches!(transaction, 0x4..=0x9) {
        return None;
    }
    Some(match error {
        Error::Malformed if matches!(transaction, 0x4 | 0x5) => HandshakeStatus::InvalidReportId,
        Error::Unsupported => HandshakeStatus::UnsupportedRequest,
        _ => HandshakeStatus::InvalidParameter,
    })
}

impl<const REPORT: usize, const ACTIONS: usize, const EVENTS: usize, const OUT: usize>
    CoreEventHandler for HidDevice<REPORT, ACTIONS, EVENTS, OUT>
{
    type Error = Error;

    fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Self::Error> {
        HidDevice::handle_core_event(self, now, event)
    }
}

impl<const REPORT: usize, const ACTIONS: usize, const EVENTS: usize, const OUT: usize> Registrar
    for HidDevice<REPORT, ACTIONS, EVENTS, OUT>
{
    fn register<S: HostOps>(&self, stack: &mut S, owner: OwnerId) -> Result<(), Error> {
        self.register_psms(stack, owner).map_err(Error::Core)
    }
}

impl<const REPORT: usize, const ACTIONS: usize, const EVENTS: usize, const OUT: usize> Timeline
    for HidDevice<REPORT, ACTIONS, EVENTS, OUT>
{
    fn handle_timeout(&mut self, now: Instant) {
        HidDevice::handle_timeout(self, now);
    }

    fn next_deadline(&self) -> Option<Instant> {
        HidDevice::next_deadline(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_classic_core::{EncryptionEnabled, SecurityRequirements};
    use bt_core::Role;

    const COMPUTER: ConnHandle = match ConnHandle::new(1) {
        Some(handle) => handle,
        None => panic!("constant handle must fit"),
    };
    const PHONE: ConnHandle = match ConnHandle::new(2) {
        Some(handle) => handle,
        None => panic!("constant handle must fit"),
    };

    const SECURE: SecurityState = SecurityState {
        authenticated: true,
        encryption: EncryptionEnabled::OnAesCcm,
        key_size: 16,
        ..SecurityState::NONE
    };

    fn input(device: &mut DefaultHidDevice, event: Event<'_>) {
        device.handle_core_event(Instant::ZERO, &event).unwrap();
    }

    fn link_up(device: &mut DefaultHidDevice, handle: ConnHandle) {
        input(
            device,
            Event::Connected {
                handle,
                addr: BdAddr::NULL,
                role: Role::Peripheral,
                encryption: EncryptionEnabled::Off,
            },
        );
    }

    fn security_changed(device: &mut DefaultHidDevice, handle: ConnHandle, state: SecurityState) {
        input(
            device,
            Event::AuthenticationComplete {
                handle: Some(handle),
                addr: BdAddr::NULL,
                status: Status::SUCCESS,
                security: state,
            },
        );
    }

    fn link_down(device: &mut DefaultHidDevice, handle: ConnHandle) {
        input(
            device,
            Event::Disconnected {
                handle,
                addr: BdAddr::NULL,
                reason: Status::REMOTE_USER_TERMINATED_CONNECTION,
            },
        );
    }

    #[test]
    fn every_link_has_to_be_secured_again() {
        let mut device = DefaultHidDevice::new(HidDeviceConfig::default()).unwrap();
        // The first link drops before it is secure.
        for secured in [false, true, true] {
            link_up(&mut device, COMPUTER);
            device.connect(Instant::ZERO, COMPUTER).unwrap();
            assert!(matches!(
                device.poll_event(),
                Some(HidEvent::SecurityRequired {
                    handle: COMPUTER,
                    ..
                })
            ));
            assert!(device.poll_action().is_none());

            if secured {
                security_changed(&mut device, COMPUTER, SECURE);
                assert!(matches!(
                    device.poll_action(),
                    Some(L2capAction::Connect {
                        handle: COMPUTER,
                        ..
                    })
                ));
            }
            link_down(&mut device, COMPUTER);
        }
    }

    /// The core reports the end of an authentication after the link is gone.
    #[test]
    fn links_that_drop_during_authentication_leave_nothing_behind() {
        let mut device = DefaultHidDevice::new(HidDeviceConfig::default()).unwrap();
        for raw in 0..DefaultHost::CONNECTION_CAPACITY as u16 {
            let phone = ConnHandle::new(0x100 + raw).unwrap();
            link_up(&mut device, phone);
            link_down(&mut device, phone);
            security_changed(&mut device, phone, SecurityState::NONE);
        }
        link_up(&mut device, COMPUTER);
        security_changed(&mut device, COMPUTER, SECURE);
        device.connect(Instant::ZERO, COMPUTER).unwrap();
        assert!(matches!(
            device.poll_action(),
            Some(L2capAction::Connect {
                handle: COMPUTER,
                ..
            })
        ));
    }

    /// The phone opens a channel of another profile.
    #[test]
    fn the_hid_link_asks_for_security_when_another_link_did() {
        let mut device = DefaultHidDevice::new(HidDeviceConfig::default()).unwrap();
        link_up(&mut device, PHONE);
        input(
            &mut device,
            Event::SecurityRequired {
                handle: PHONE,
                addr: BdAddr::NULL,
                psm: 0x0003,
                requirements: SecurityRequirements::encrypted(),
            },
        );
        assert!((0..10_000).any(|_| device.poll_event().is_none()));

        link_up(&mut device, COMPUTER);
        device.connect(Instant::ZERO, COMPUTER).unwrap();
        assert!(matches!(
            device.poll_event(),
            Some(HidEvent::SecurityRequired {
                handle: COMPUTER,
                ..
            })
        ));
    }

    #[test]
    fn another_link_does_not_change_the_security_of_the_hid_link() {
        let mut device = DefaultHidDevice::new(HidDeviceConfig::default()).unwrap();
        link_up(&mut device, COMPUTER);
        security_changed(&mut device, COMPUTER, SECURE);
        link_up(&mut device, PHONE);
        security_changed(
            &mut device,
            PHONE,
            SecurityState {
                authenticated: true,
                ..SecurityState::NONE
            },
        );
        link_down(&mut device, PHONE);

        input(
            &mut device,
            Event::L2capChannelRequest {
                handle: COMPUTER,
                cid: ChannelId::new(0x40).unwrap(),
                psm: CONTROL_CHANNEL_PSM,
            },
        );
        assert!(matches!(
            device.poll_action(),
            Some(L2capAction::Accept { .. })
        ));
    }

    /// A BIOS sets boot protocol. The operating system expects report protocol.
    #[test]
    fn a_new_connection_starts_in_the_configured_protocol() {
        let mut device = DefaultHidDevice::new(HidDeviceConfig::default()).unwrap();
        let cid = ChannelId::new(0x40).unwrap();
        for link_goes_down in [false, true] {
            link_up(&mut device, COMPUTER);
            input(
                &mut device,
                Event::L2capChannelOpened {
                    handle: COMPUTER,
                    cid,
                    psm: CONTROL_CHANNEL_PSM,
                    mtu: 672,
                    direction: ChannelDirection::Inbound,
                },
            );
            // SET_PROTOCOL(boot), SET_IDLE(10)
            for data in [&[0x70][..], &[0x90, 10]] {
                input(
                    &mut device,
                    Event::L2capData {
                        handle: COMPUTER,
                        cid,
                        data,
                    },
                );
            }
            assert_eq!((device.protocol(), device.idle()), (Protocol::Boot, 10));

            if link_goes_down {
                link_down(&mut device, COMPUTER);
            } else {
                input(
                    &mut device,
                    Event::L2capChannelClosed {
                        handle: COMPUTER,
                        cid,
                        psm: CONTROL_CHANNEL_PSM,
                        direction: ChannelDirection::Inbound,
                        reason: Status::REMOTE_USER_TERMINATED_CONNECTION,
                    },
                );
            }
            assert_eq!((device.protocol(), device.idle()), (Protocol::Report, 0));
        }
    }
}
