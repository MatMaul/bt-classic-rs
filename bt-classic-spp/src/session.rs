//! The sans-IO Serial Port Profile serial-port facade.
//!
//! One [`Spp`] owns one RFCOMM multiplexer and one serial-port session. A
//! client discovers the peer's Serial Port service over SDP, opens the RFCOMM
//! DLC on the advertised server channel, and exchanges a byte stream. A server
//! listens on its configured server channel, accepts an inbound DLC, and
//! exposes the same byte stream.
//!
//! The facade returns [`bt_classic_core::L2capAction`] values for SDP, L2CAP,
//! and RFCOMM operations. Actions must be delivered before polling again.

use bt_classic_core::collections::Deque;
use bt_classic_core::{
    BdAddr, ConnHandle, CoreEventHandler, Event, Instant, L2capAction, L2capEvent, LinkEvent,
    SecurityState, Status,
};
use bt_classic_rfcomm::{MAX_DATA_EVENT, RfcommEvent, RfcommSession, frame};

use crate::error::Error;
use crate::profile::{SppConfig, SppEvent, SppState};
use crate::sdp::{self, Discovery, RecordInfo, SdpAction};

#[derive(Clone, Copy, Debug)]
enum QueuedEvent {
    Connected {
        handle: ConnHandle,
        dlci: u8,
        server_channel: u8,
    },
    Incoming {
        handle: ConnHandle,
        dlci: u8,
        server_channel: u8,
    },
    Data {
        handle: ConnHandle,
        dlci: u8,
        len: u16,
        data: [u8; MAX_DATA_EVENT],
    },
    WriteReady {
        handle: ConnHandle,
        dlci: u8,
    },
    Disconnected {
        handle: ConnHandle,
        reason: Status,
    },
    SecurityRequired {
        handle: ConnHandle,
        requirements: bt_classic_core::SecurityRequirements,
    },
    Error(Error),
}

#[derive(Clone, Copy, Debug)]
enum RfcommStep {
    None,
    Incoming {
        handle: ConnHandle,
        dlci: u8,
        server_channel: u8,
    },
    Opened {
        handle: ConnHandle,
        dlci: u8,
    },
    Data {
        handle: ConnHandle,
        dlci: u8,
        len: usize,
    },
    Closed {
        handle: ConnHandle,
        dlci: u8,
        reason: Status,
    },
    Credit {
        handle: ConnHandle,
        dlci: u8,
    },
    Error(bt_classic_rfcomm::Error),
}

/// A sans-IO Serial Port Profile serial port.
///
/// `MAX_DLCS` bounds the RFCOMM data channels (one is used by an idle or
/// connected serial port), `TX_CAPACITY` bounds the bytes queued for
/// transmission, `RX_BACKLOG` bounds the bytes waiting to be parsed from L2CAP,
/// and `MAX_EVENTS` bounds both the RFCOMM and application event queues.
pub struct Spp<
    const MAX_DLCS: usize = 2,
    const TX_CAPACITY: usize = 1024,
    const RX_BACKLOG: usize = 1024,
    const MAX_EVENTS: usize = 16,
> {
    config: SppConfig,
    now: Instant,
    rfcomm: RfcommSession<MAX_DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>,
    discovery: Discovery,
    state: SppState,
    handle: Option<ConnHandle>,
    addr: Option<BdAddr>,
    dlci: Option<u8>,
    listening: bool,
    connect_requested: bool,
    direct_channel: Option<u8>,
    awaiting_security: bool,
    security: SecurityState,
    session_active: bool,
    write_ready_queued: bool,
    events: Deque<QueuedEvent, MAX_EVENTS>,
    event_scratch: [u8; MAX_DATA_EVENT],
    events_dropped: u32,
    protocol_errors: u32,
}

/// The default SPP serial-port capacities.
pub type DefaultSpp = Spp<2, 1024, 1024, 16>;

impl<
    const MAX_DLCS: usize,
    const TX_CAPACITY: usize,
    const RX_BACKLOG: usize,
    const MAX_EVENTS: usize,
> bt_classic_core::ActionSource for Spp<MAX_DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>
{
    type Action<'a>
        = L2capAction<'a>
    where
        Self: 'a;

    fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        Spp::poll_action(self)
    }
}

impl<
    const MAX_DLCS: usize,
    const TX_CAPACITY: usize,
    const RX_BACKLOG: usize,
    const MAX_EVENTS: usize,
> Spp<MAX_DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>
{
    /// Creates a serial port with the given configuration.
    pub fn new(config: SppConfig) -> Result<Self, Error> {
        config.validate()?;
        let rfcomm = RfcommSession::new(config.rfcomm)?;
        Ok(Self {
            config,
            now: Instant::ZERO,
            rfcomm,
            discovery: sdp::discovery(),
            state: SppState::Idle,
            handle: None,
            addr: None,
            dlci: None,
            listening: false,
            connect_requested: false,
            direct_channel: None,
            awaiting_security: false,
            security: SecurityState::NONE,
            session_active: false,
            write_ready_queued: false,
            events: Deque::new(),
            event_scratch: [0; MAX_DATA_EVENT],
            events_dropped: 0,
            protocol_errors: 0,
        })
    }

    /// Returns the configuration.
    #[must_use]
    pub const fn config(&self) -> SppConfig {
        self.config
    }

    /// Returns the current state.
    #[must_use]
    pub const fn state(&self) -> SppState {
        self.state
    }

    /// Returns the bound ACL connection handle.
    #[must_use]
    pub const fn handle(&self) -> Option<ConnHandle> {
        self.handle
    }

    /// Returns the peer address, once known.
    #[must_use]
    pub const fn peer_addr(&self) -> Option<BdAddr> {
        self.addr
    }

    /// Returns the open RFCOMM DLCI.
    #[must_use]
    pub const fn dlci(&self) -> Option<u8> {
        self.dlci
    }

    /// Returns whether the serial-port data channel is open.
    #[must_use]
    pub const fn is_connected(&self) -> bool {
        self.session_active && matches!(self.state, SppState::Connected)
    }

    /// Returns whether the server is listening for an inbound connection.
    #[must_use]
    pub const fn is_listening(&self) -> bool {
        self.listening
    }

    /// Returns the number of events dropped because the queue was full.
    #[must_use]
    pub const fn events_dropped(&self) -> u32 {
        self.events_dropped
    }

    /// Returns the number of malformed frames or connection attempts observed.
    #[must_use]
    pub const fn protocol_errors(&self) -> u32 {
        self.protocol_errors
            .saturating_add(self.rfcomm.protocol_errors())
    }

    /// Registers the RFCOMM PSM with the session's policy.
    ///
    /// Call this after `Event::Ready`. The server leaves acceptance to the
    /// session, so [`SppConfig::rfcomm`] controls whether an inbound DLC is
    /// accepted automatically or reported as [`SppEvent::Incoming`].
    pub fn register_psms(
        &self,
        stack: &mut impl bt_classic_core::StackOps,
    ) -> Result<(), bt_classic_core::Error> {
        self.rfcomm.register_psms(stack)
    }

    /// Connects to the Serial Port service at `addr`.
    ///
    /// SDP discovery starts as soon as the ACL handle is known through
    /// [`Event::Connected`](bt_classic_core::Event::Connected).
    pub fn connect(&mut self, now: Instant, addr: BdAddr) -> Result<(), Error> {
        self.begin_connect(now, addr, None)
    }

    /// Connects to `server_channel` at `addr` without SDP discovery.
    ///
    /// This is useful for peers that do not publish an SDP record or for
    /// applications that already know the channel.
    pub fn connect_channel(
        &mut self,
        now: Instant,
        addr: BdAddr,
        server_channel: u8,
    ) -> Result<(), Error> {
        if !frame::is_server_channel(server_channel) {
            return Err(Error::InvalidParameter);
        }
        self.begin_connect(now, addr, Some(server_channel))
    }

    fn begin_connect(
        &mut self,
        now: Instant,
        addr: BdAddr,
        channel: Option<u8>,
    ) -> Result<(), Error> {
        self.now = now;
        if !matches!(
            self.state,
            SppState::Idle
                | SppState::WaitingForLink
                | SppState::WaitingForSecurity
                | SppState::Listening
        ) {
            return Err(Error::UnexpectedState);
        }
        self.addr = Some(addr);
        self.connect_requested = true;
        self.direct_channel = channel;
        match self.handle {
            Some(handle) => {
                if !self.security_satisfied() {
                    self.require_security();
                    return Ok(());
                }
                self.connect_requested = false;
                match self.direct_channel.take() {
                    Some(channel) => self.begin_rfcomm(handle, channel),
                    None => self.begin_discovery(handle),
                }
            }
            None => {
                self.state = SppState::WaitingForLink;
                Ok(())
            }
        }
    }

    /// Listens for an inbound Serial Port connection on the configured RFCOMM
    /// server channel.
    pub fn listen(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if !matches!(
            self.state,
            SppState::Idle
                | SppState::WaitingForLink
                | SppState::WaitingForSecurity
                | SppState::Listening
        ) {
            return Err(Error::UnexpectedState);
        }
        self.listening = true;
        match self.handle {
            Some(handle) => {
                if !self.security_satisfied() {
                    self.require_security();
                    return Ok(());
                }
                self.rfcomm
                    .listen(now, handle, self.config.server_channel)?;
                self.state = SppState::Listening;
                Ok(())
            }
            None => {
                self.state = SppState::WaitingForLink;
                Ok(())
            }
        }
    }

    /// Accepts a data channel reported with [`SppEvent::Incoming`].
    pub fn accept(&mut self, now: Instant, dlci: u8) -> Result<(), Error> {
        self.now = now;
        self.rfcomm.accept(now, dlci)?;
        self.drain_rfcomm(now);
        Ok(())
    }

    /// Rejects a data channel reported with [`SppEvent::Incoming`].
    pub fn reject(&mut self, now: Instant, dlci: u8) -> Result<(), Error> {
        self.now = now;
        self.rfcomm.reject(now, dlci)?;
        self.drain_rfcomm(now);
        Ok(())
    }

    /// Queues bytes for transmission.
    ///
    /// Returns the number of bytes accepted, which may be smaller than
    /// `data.len()` when the per-DLC transmit buffer is partly full. A zero
    /// result means the caller should wait for [`SppEvent::WriteReady`] (or
    /// another opportunity) before retrying. The underlying RFCOMM session
    /// fragments accepted bytes across UIH frames and applies credit-based flow
    /// control.
    pub fn send(&mut self, data: &[u8]) -> Result<usize, Error> {
        if !self.is_connected() {
            return Err(Error::UnexpectedState);
        }
        let dlci = self.dlci.ok_or(Error::UnexpectedState)?;
        if data.is_empty() {
            return Ok(0);
        }
        let free = self.rfcomm.tx_free(dlci);
        if free == 0 {
            return Ok(0);
        }
        let count = data.len().min(free);
        self.rfcomm.send(dlci, &data[..count])?;
        Ok(count)
    }

    /// Returns whether the transmit buffer has no queued bytes.
    #[must_use]
    pub fn tx_is_empty(&self) -> bool {
        match self.dlci {
            Some(dlci) => self.rfcomm.tx_is_empty(dlci),
            None => true,
        }
    }

    /// Closes the data channel but leaves the RFCOMM multiplexer open.
    ///
    /// A server may accept a new inbound data channel afterwards on the same
    /// multiplexer. The session emits [`SppEvent::Disconnected`] when the peer
    /// acknowledges the close.
    pub fn close(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        let Some(dlci) = self.dlci else {
            return Ok(());
        };
        self.state = SppState::Disconnecting;
        self.rfcomm.close_at(now, dlci)?;
        self.drain_rfcomm(now);
        Ok(())
    }

    /// Closes the data channel, the RFCOMM multiplexer, and the L2CAP channel.
    pub fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if let Some(handle) = self.handle {
            self.discovery.abort(handle);
        }
        let result = self.rfcomm.disconnect(now);
        let was_active = self.session_active;
        self.dlci = None;
        self.session_active = false;
        if was_active {
            self.state = SppState::Disconnecting;
            if let Some(handle) = self.handle {
                self.emit(QueuedEvent::Disconnected {
                    handle,
                    reason: Status::CONNECTION_TERMINATED_BY_LOCAL_HOST,
                });
            }
        } else if self.listening && self.handle.is_some() {
            self.state = SppState::Listening;
        } else if self.handle.is_some() {
            self.state = SppState::Idle;
        } else if self.listening {
            self.state = SppState::WaitingForLink;
        } else {
            self.state = SppState::Idle;
        }
        self.drain_rfcomm(now);
        match result {
            Ok(()) => Ok(()),
            Err(bt_classic_rfcomm::Error::UnexpectedState)
            | Err(bt_classic_rfcomm::Error::NotFound) => Ok(()),
            Err(error) => Err(Error::Rfcomm(error)),
        }
    }

    /// Returns the next queued action.
    pub fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        if self.discovery.has_action() {
            let action = self.discovery.pop_action()?;
            return Some(match action {
                SdpAction::Connect(handle) => L2capAction::SdpConnect { handle },
                SdpAction::Search(handle) => L2capAction::SdpSearch {
                    handle,
                    pattern: self.discovery.pattern(),
                    attributes: self.discovery.attributes(),
                    max_bytes: self.config.sdp_max_bytes,
                },
                SdpAction::Continue(handle) => L2capAction::SdpContinue { handle },
                SdpAction::Disconnect(handle) => L2capAction::SdpDisconnect { handle },
            });
        }
        self.rfcomm.poll_action()
    }

    /// Returns whether an action is queued.
    #[must_use]
    pub fn has_action(&self) -> bool {
        self.discovery.has_action() || self.rfcomm.has_action()
    }

    /// Returns the next application event.
    pub fn poll_event(&mut self) -> Option<SppEvent<'_>> {
        let event = self.events.pop_front()?;
        Some(match event {
            QueuedEvent::Connected {
                handle,
                dlci,
                server_channel,
            } => SppEvent::Connected {
                handle,
                dlci,
                server_channel,
            },
            QueuedEvent::Incoming {
                handle,
                dlci,
                server_channel,
            } => SppEvent::Incoming {
                handle,
                dlci,
                server_channel,
            },
            QueuedEvent::Data {
                handle,
                dlci,
                len,
                data,
            } => {
                let len = usize::from(len);
                self.event_scratch[..len].copy_from_slice(&data[..len]);
                SppEvent::Data {
                    handle,
                    dlci,
                    data: &self.event_scratch[..len],
                }
            }
            QueuedEvent::WriteReady { handle, dlci } => {
                self.write_ready_queued = false;
                SppEvent::WriteReady { handle, dlci }
            }
            QueuedEvent::Disconnected { handle, reason } => {
                SppEvent::Disconnected { handle, reason }
            }
            QueuedEvent::SecurityRequired {
                handle,
                requirements,
            } => SppEvent::SecurityRequired {
                handle,
                requirements,
            },
            QueuedEvent::Error(error) => SppEvent::Error(error),
        })
    }

    /// Consumes one core event.
    pub fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error> {
        self.now = now;

        let rfcomm_result = self.rfcomm.handle_core_event(now, event);
        self.drain_rfcomm(now);
        if let Err(error) = rfcomm_result {
            let error = Error::Rfcomm(error);
            self.emit(QueuedEvent::Error(error));
            return Err(error);
        }

        if let Some(L2capEvent::TxReady { cid }) = event.l2cap()
            && self.rfcomm.cid() == Some(cid)
        {
            self.queue_write_ready();
        }

        if let Some(link) = event.link() {
            match link {
                LinkEvent::Connected { handle, addr } => {
                    self.on_connected(handle, addr)?;
                }
                LinkEvent::Disconnected { handle, reason: _ } => {
                    if self.handle.is_none() || self.handle == Some(handle) {
                        self.reset_link();
                    }
                }
                LinkEvent::SecurityState { handle, state } => {
                    self.on_security(handle, state)?;
                }
                LinkEvent::SecurityRequired {
                    handle,
                    requirements,
                } => {
                    if self.handle.is_some() && self.handle != Some(handle) {
                        return Ok(());
                    }
                    self.awaiting_security = true;
                    if !matches!(self.state, SppState::Connected) {
                        self.state = SppState::WaitingForSecurity;
                    }
                    self.emit(QueuedEvent::SecurityRequired {
                        handle,
                        requirements,
                    });
                }
            }
        }

        match sdp::handle_input(&mut self.discovery, event) {
            Ok(Some(info)) => self.on_record(info)?,
            Ok(None) => {}
            Err(error) => {
                self.emit(QueuedEvent::Error(error));
                return Err(error);
            }
        }
        Ok(())
    }

    /// Expires timers and retries outstanding RFCOMM procedures.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.now = now;
        self.rfcomm.handle_timeout(now);
        self.drain_rfcomm(now);
    }

    /// Returns the next deadline.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        self.rfcomm.next_deadline()
    }

    fn on_connected(&mut self, handle: ConnHandle, addr: BdAddr) -> Result<(), Error> {
        if self.handle.is_some() {
            return Ok(());
        }
        self.handle = Some(handle);
        if self.addr.is_none() {
            self.addr = Some(addr);
        }
        if !self.security_satisfied() {
            self.require_security();
            return Ok(());
        }
        self.link_ready()
    }

    fn on_security(&mut self, handle: ConnHandle, state: SecurityState) -> Result<(), Error> {
        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        self.security = state;
        if self.awaiting_security && self.security_satisfied() {
            self.awaiting_security = false;
            if !self.session_active {
                self.link_ready()?;
            }
        }
        Ok(())
    }

    fn link_ready(&mut self) -> Result<(), Error> {
        let Some(handle) = self.handle else {
            return Err(Error::UnexpectedState);
        };
        if self.listening {
            self.rfcomm
                .listen(self.now, handle, self.config.server_channel)?;
            if !matches!(self.state, SppState::Connected) {
                self.state = SppState::Listening;
            }
        }
        if self.connect_requested {
            self.connect_requested = false;
            match self.direct_channel.take() {
                Some(channel) => self.begin_rfcomm(handle, channel)?,
                None => self.begin_discovery(handle)?,
            }
        }
        Ok(())
    }

    fn begin_discovery(&mut self, handle: ConnHandle) -> Result<(), Error> {
        self.state = SppState::Discovering;
        self.discovery.start(handle)?;
        Ok(())
    }

    fn begin_rfcomm(&mut self, handle: ConnHandle, server_channel: u8) -> Result<(), Error> {
        self.state = SppState::Connecting;
        self.rfcomm.connect(self.now, handle, server_channel)?;
        Ok(())
    }

    fn on_record(&mut self, info: RecordInfo) -> Result<(), Error> {
        let Some(handle) = self.handle else {
            return Ok(());
        };
        if self.dlci.is_some() || matches!(self.state, SppState::Connected) {
            return Ok(());
        }
        let channel = info.server_channel.ok_or(Error::NotFound)?;
        self.begin_rfcomm(handle, channel)
    }

    fn security_satisfied(&self) -> bool {
        match self.config.security {
            Some(requirements) => requirements.is_satisfied_by(self.security),
            None => true,
        }
    }

    fn require_security(&mut self) {
        if self.awaiting_security {
            return;
        }
        self.awaiting_security = true;
        self.state = SppState::WaitingForSecurity;
        if let (Some(handle), Some(requirements)) = (self.handle, self.config.security) {
            self.emit(QueuedEvent::SecurityRequired {
                handle,
                requirements,
            });
        }
    }

    fn reset_link(&mut self) {
        self.discovery.reset();
        self.handle = None;
        self.addr = None;
        self.dlci = None;
        self.connect_requested = false;
        self.direct_channel = None;
        self.awaiting_security = false;
        self.security = SecurityState::NONE;
        self.session_active = false;
        self.state = if self.listening {
            SppState::WaitingForLink
        } else {
            SppState::Idle
        };
    }

    fn rfcomm_step(event: RfcommEvent<'_>, data: &mut [u8; MAX_DATA_EVENT]) -> RfcommStep {
        match event {
            RfcommEvent::Connected { .. } => RfcommStep::None,
            RfcommEvent::Incoming {
                handle,
                dlci,
                server_channel,
            } => RfcommStep::Incoming {
                handle,
                dlci,
                server_channel,
            },
            RfcommEvent::ChannelOpened { handle, dlci } => RfcommStep::Opened { handle, dlci },
            RfcommEvent::Data {
                handle,
                dlci,
                data: bytes,
            } => {
                let len = bytes.len().min(MAX_DATA_EVENT);
                data[..len].copy_from_slice(&bytes[..len]);
                RfcommStep::Data { handle, dlci, len }
            }
            RfcommEvent::Closed {
                handle,
                dlci,
                reason,
            } => RfcommStep::Closed {
                handle,
                dlci,
                reason,
            },
            RfcommEvent::Credit { handle, dlci, .. } => RfcommStep::Credit { handle, dlci },
            RfcommEvent::Error(error) => RfcommStep::Error(error),
        }
    }

    // The explicit `loop` keeps the RFCOMM event borrow short enough to copy
    // its payload before the session is mutated again.
    #[allow(clippy::while_let_loop)]
    fn drain_rfcomm(&mut self, now: Instant) {
        self.now = now;
        loop {
            let Some(event) = self.rfcomm.poll_event() else {
                break;
            };
            let mut data = [0u8; MAX_DATA_EVENT];
            match Self::rfcomm_step(event, &mut data) {
                RfcommStep::None => {}
                RfcommStep::Incoming {
                    handle,
                    dlci,
                    server_channel,
                } => {
                    if self.config.rfcomm.auto_accept {
                        let _ = self.rfcomm.accept(now, dlci);
                    } else {
                        self.emit(QueuedEvent::Incoming {
                            handle,
                            dlci,
                            server_channel,
                        });
                    }
                }
                RfcommStep::Opened { handle, dlci } => self.on_channel_opened(handle, dlci),
                RfcommStep::Data { handle, dlci, len } => {
                    if self.dlci == Some(dlci) {
                        self.queue_data(handle, dlci, &data[..len]);
                    }
                }
                RfcommStep::Closed {
                    handle,
                    dlci,
                    reason,
                } => self.on_closed(handle, dlci, reason),
                RfcommStep::Credit { handle, dlci } => {
                    if self.dlci == Some(dlci) && self.handle == Some(handle) {
                        self.queue_write_ready();
                    }
                }
                RfcommStep::Error(error) => {
                    self.protocol_errors = self.protocol_errors.saturating_add(1);
                    self.emit(QueuedEvent::Error(Error::Rfcomm(error)));
                }
            }
        }
    }

    fn on_channel_opened(&mut self, handle: ConnHandle, dlci: u8) {
        if self.handle.is_some() && self.handle != Some(handle) {
            return;
        }
        if let Some(current) = self.dlci {
            if current == dlci {
                return;
            }
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            let _ = self.rfcomm.close_at(self.now, dlci);
            self.emit(QueuedEvent::Error(Error::NoResources));
            return;
        }
        self.handle = Some(handle);
        self.dlci = Some(dlci);
        self.session_active = true;
        self.connect_requested = false;
        self.state = SppState::Connected;
        self.emit(QueuedEvent::Connected {
            handle,
            dlci,
            server_channel: frame::server_channel(dlci),
        });
        self.write_ready_queued = false;
        self.queue_write_ready();
    }

    fn on_closed(&mut self, handle: ConnHandle, dlci: u8, reason: Status) {
        if dlci != 0 && self.dlci != Some(dlci) {
            return;
        }
        let handle = self.handle.unwrap_or(handle);
        let was_active = self.session_active;
        self.dlci = None;
        self.session_active = false;
        if was_active {
            self.emit(QueuedEvent::Disconnected { handle, reason });
        }
        if self.handle.is_some() && self.listening {
            self.state = SppState::Listening;
        } else if self.handle.is_some() {
            self.state = SppState::Idle;
        } else if self.listening {
            self.state = SppState::WaitingForLink;
        } else {
            self.state = SppState::Idle;
        }
    }

    fn queue_data(&mut self, handle: ConnHandle, dlci: u8, bytes: &[u8]) {
        let len = bytes.len().min(MAX_DATA_EVENT);
        let mut data = [0u8; MAX_DATA_EVENT];
        data[..len].copy_from_slice(&bytes[..len]);
        self.emit(QueuedEvent::Data {
            handle,
            dlci,
            len: len as u16,
            data,
        });
    }

    fn queue_write_ready(&mut self) {
        if self.write_ready_queued {
            return;
        }
        let (Some(handle), Some(dlci)) = (self.handle, self.dlci) else {
            return;
        };
        self.write_ready_queued = true;
        self.emit(QueuedEvent::WriteReady { handle, dlci });
    }

    fn emit(&mut self, event: QueuedEvent) {
        if self.events.push_back(event).is_err() {
            self.events_dropped = self.events_dropped.saturating_add(1);
            if matches!(event, QueuedEvent::WriteReady { .. }) {
                self.write_ready_queued = false;
            }
        }
    }
}

impl<
    const MAX_DLCS: usize,
    const TX_CAPACITY: usize,
    const RX_BACKLOG: usize,
    const MAX_EVENTS: usize,
> CoreEventHandler for Spp<MAX_DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>
{
    type Error = Error;

    fn owned_psms(&self) -> &[u16] {
        &[bt_classic_rfcomm::PSM]
    }

    fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Self::Error> {
        Spp::handle_core_event(self, now, event)
    }
}
