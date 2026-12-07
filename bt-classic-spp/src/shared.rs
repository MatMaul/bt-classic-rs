//! The session-less Serial Port Profile state machine.
//!
//! [`SppCore`] owns the SDP discovery, the serial-port state, and the queued
//! application events, but it does not own an RFCOMM multiplexer. Every method
//! that needs to open, close, accept, or send on a DLC takes the caller's
//! session. That lets a composed stack own one `RfcommSession` per ACL link and
//! share it with HFP/HSP, SPP, and the OBEX profiles.
//!
//! [`super::Spp`] wraps this type with an owned session for applications that
//! use SPP alone. A shared session must have routing enabled (the composed
//! stack disables `auto_accept` and routes inbound DLCs by server channel).

use bt_classic_core::collections::Deque;
use bt_classic_core::{
    BdAddr, ConnHandle, Error as CoreError, Event, HostOps, Instant, L2capAction, LinkEvent,
    SecurityState, Status,
};
use bt_classic_rfcomm::{MAX_DATA_EVENT, RfcommEvent, RfcommSession, ServerChannel, frame};

use crate::error::Error;
use crate::profile::{SppConfig, SppEvent, SppState};
use crate::sdp::{self, Discovery, RecordInfo, SdpAction};

#[derive(Clone, Copy, Debug)]
enum QueuedEvent {
    Connected {
        handle: ConnHandle,
        dlci: u8,
        server_channel: ServerChannel,
    },
    Incoming {
        handle: ConnHandle,
        dlci: u8,
        server_channel: ServerChannel,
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
    Incoming,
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

/// A sans-IO Serial Port Profile state machine that borrows its RFCOMM session.
///
/// `MAX_EVENTS` bounds the application event queue. The data event scratch
/// buffer is [`bt_classic_rfcomm::MAX_DATA_EVENT`] bytes.
pub struct SppCore<const MAX_EVENTS: usize = 16> {
    config: SppConfig,
    now: Instant,
    discovery: Discovery,
    state: SppState,
    handle: Option<ConnHandle>,
    addr: Option<BdAddr>,
    dlci: Option<u8>,
    listening: bool,
    connect_requested: bool,
    direct_channel: Option<ServerChannel>,
    awaiting_security: bool,
    security: SecurityState,
    session_active: bool,
    write_ready_queued: bool,
    events: Deque<QueuedEvent, MAX_EVENTS>,
    event_scratch: [u8; MAX_DATA_EVENT],
    events_dropped: u32,
    protocol_errors: u32,
}

/// The default session-less SPP capacities.
pub type DefaultSppCore = SppCore<16>;

impl<const MAX_EVENTS: usize> SppCore<MAX_EVENTS> {
    /// Creates a serial-port core with the given configuration.
    pub fn new(config: SppConfig) -> Result<Self, Error> {
        config.validate()?;
        Ok(Self {
            config,
            now: Instant::ZERO,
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
    }

    /// Registers the shared RFCOMM PSM for a server that accepts every channel.
    ///
    /// Composed stacks register PSM `0x0003` once through the session they own;
    /// this helper mirrors that policy for callers that drive the core alone.
    pub fn register_psms(
        &self,
        stack: &mut impl HostOps,
        owner: bt_classic_core::OwnerId,
    ) -> Result<(), CoreError> {
        stack.register_psm_for(
            bt_classic_core::Psm::RFCOMM,
            owner,
            bt_classic_core::PsmPolicy::from_channel_params(self.config.rfcomm.l2cap_params),
        )
    }

    /// Connects to the Serial Port service at `addr`.
    pub fn connect<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        now: Instant,
        addr: BdAddr,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        self.begin_connect(now, addr, None, rfcomm)
    }

    /// Connects to `server_channel` at `addr` without SDP discovery.
    pub fn connect_channel<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        now: Instant,
        addr: BdAddr,
        server_channel: ServerChannel,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        self.begin_connect(now, addr, Some(server_channel), rfcomm)
    }

    fn begin_connect<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        now: Instant,
        addr: BdAddr,
        channel: Option<ServerChannel>,
        rfcomm: &mut RfcommSession<D, T, R, E>,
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
                    Some(channel) => self.begin_rfcomm(handle, channel, rfcomm),
                    None => self.begin_discovery(handle),
                }
            }
            None => {
                self.state = SppState::WaitingForLink;
                Ok(())
            }
        }
    }

    /// Listens for an inbound Serial Port connection on the configured channel.
    pub fn listen<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        now: Instant,
        rfcomm: &mut RfcommSession<D, T, R, E>,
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
        self.listening = true;
        match self.handle {
            Some(handle) => {
                if !self.security_satisfied() {
                    self.require_security();
                    return Ok(());
                }
                rfcomm.listen(now, handle, self.config.server_channel)?;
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
    pub fn accept<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        now: Instant,
        dlci: u8,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        self.now = now;
        rfcomm.accept(now, dlci)?;
        Ok(())
    }

    /// Rejects a data channel reported with [`SppEvent::Incoming`].
    pub fn reject<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        now: Instant,
        dlci: u8,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        self.now = now;
        rfcomm.reject(now, dlci)?;
        Ok(())
    }

    /// Queues bytes for transmission on the open DLC.
    pub fn send<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        data: &[u8],
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<usize, Error> {
        if !self.is_connected() {
            return Err(Error::UnexpectedState);
        }
        let dlci = self.dlci.ok_or(Error::UnexpectedState)?;
        if data.is_empty() {
            return Ok(0);
        }
        let free = rfcomm.tx_free(dlci);
        if free == 0 {
            return Ok(0);
        }
        let count = data.len().min(free);
        rfcomm.send(dlci, &data[..count])?;
        Ok(count)
    }

    /// Returns whether the transmit buffer has no queued bytes.
    #[must_use]
    pub fn tx_is_empty<const D: usize, const T: usize, const R: usize, const E: usize>(
        &self,
        rfcomm: &RfcommSession<D, T, R, E>,
    ) -> bool {
        match self.dlci {
            Some(dlci) => rfcomm.tx_is_empty(dlci),
            None => true,
        }
    }

    /// Closes the data channel but leaves the RFCOMM multiplexer open.
    pub fn close<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        now: Instant,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        self.now = now;
        let Some(dlci) = self.dlci else {
            return Ok(());
        };
        self.state = SppState::Disconnecting;
        rfcomm.close_at(now, dlci)?;
        Ok(())
    }

    /// Closes the data channel, the RFCOMM multiplexer, and the L2CAP channel.
    pub fn disconnect<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        now: Instant,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        self.now = now;
        if let Some(handle) = self.handle {
            self.discovery.abort(handle);
        }
        let result = rfcomm.disconnect(now);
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
        match result {
            Ok(()) => Ok(()),
            Err(bt_classic_rfcomm::Error::UnexpectedState)
            | Err(bt_classic_rfcomm::Error::NotFound) => Ok(()),
            Err(error) => Err(Error::Rfcomm(error)),
        }
    }

    /// Returns the next queued SDP action.
    ///
    /// RFCOMM lifecycle and data actions are emitted by the shared session, not
    /// by this core.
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
        None
    }

    /// Returns whether an SDP action is queued.
    #[must_use]
    pub fn has_action(&self) -> bool {
        self.discovery.has_action()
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
    ///
    /// Only link and SDP events are handled here; the caller forwards L2CAP and
    /// link events to the shared RFCOMM session separately. `rfcomm` is used to
    /// start a listen or connect once the link is ready.
    pub fn handle_core_event<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        now: Instant,
        event: &Event<'_>,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        self.now = now;

        if let Some(link) = event.link() {
            match link {
                LinkEvent::Connected { handle, addr } => self.on_connected(handle, addr, rfcomm)?,
                LinkEvent::Disconnected { handle, .. } => {
                    if self.handle.is_none() || self.handle == Some(handle) {
                        self.reset_link();
                    }
                }
                LinkEvent::SecurityState { handle, state } => {
                    self.on_security(handle, state, rfcomm)?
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

        // Ignore the SDP channel lifecycle that the shared session also sees;
        // the discovery only consumes service records and completion events.
        match sdp::handle_input(&mut self.discovery, event) {
            Ok(Some(info)) => self.on_record(info, rfcomm)?,
            Ok(None) => {}
            Err(error) => {
                self.emit(QueuedEvent::Error(error));
                return Err(error);
            }
        }
        Ok(())
    }

    /// Routes one RFCOMM event from the shared session to this serial port.
    ///
    /// Inbound DLCs are not accepted here; use [`Self::is_listening`] and the
    /// caller's server-channel routing, then either accept the DLC through the
    /// session or call [`Self::handle_incoming`] to report it.
    pub fn handle_rfcomm_event(
        &mut self,
        now: Instant,
        event: &RfcommEvent<'_>,
    ) -> Result<(), Error> {
        self.now = now;
        let mut data = [0u8; MAX_DATA_EVENT];
        match Self::rfcomm_step(*event, &mut data) {
            RfcommStep::None | RfcommStep::Incoming => {}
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
        Ok(())
    }

    /// Reports an inbound DLC owned by this server when manual accept is enabled.
    ///
    /// Call this instead of accepting the DLC when
    /// [`SppConfig::rfcomm`] has `auto_accept = false`. The application answers
    /// with [`Self::accept`] or [`Self::reject`].
    pub fn handle_incoming(
        &mut self,
        _now: Instant,
        handle: ConnHandle,
        dlci: u8,
        server_channel: ServerChannel,
    ) {
        self.emit(QueuedEvent::Incoming {
            handle,
            dlci,
            server_channel,
        });
    }

    /// Returns whether this core wants an inbound DLC on `server_channel`.
    #[must_use]
    pub fn owns_server_channel(&self, server_channel: ServerChannel) -> bool {
        self.listening && server_channel == self.config.server_channel
    }

    /// Queues a write-ready event after the session reports room to send.
    pub fn handle_tx_ready(&mut self) {
        if self.is_connected() {
            self.queue_write_ready();
        }
    }

    /// Queues a profile error for the application.
    pub fn push_error(&mut self, error: Error) {
        self.emit(QueuedEvent::Error(error));
    }

    /// Advances the profile timers.
    ///
    /// SPP has no timers of its own; the shared session owns the RFCOMM
    /// deadlines.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.now = now;
    }

    /// Returns the next profile deadline, which is always `None`.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        None
    }

    fn on_connected<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        handle: ConnHandle,
        addr: BdAddr,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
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
        self.link_ready(rfcomm)
    }

    fn on_security<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        handle: ConnHandle,
        state: SecurityState,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        self.security = state;
        if self.awaiting_security && self.security_satisfied() {
            self.awaiting_security = false;
            if !self.session_active {
                self.link_ready(rfcomm)?;
            }
        }
        Ok(())
    }

    fn link_ready<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        let Some(handle) = self.handle else {
            return Err(Error::UnexpectedState);
        };
        if self.listening {
            rfcomm.listen(self.now, handle, self.config.server_channel)?;
            if !matches!(self.state, SppState::Connected) {
                self.state = SppState::Listening;
            }
        }
        if self.connect_requested {
            self.connect_requested = false;
            match self.direct_channel.take() {
                Some(channel) => self.begin_rfcomm(handle, channel, rfcomm)?,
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

    fn begin_rfcomm<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        handle: ConnHandle,
        server_channel: ServerChannel,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        self.state = SppState::Connecting;
        rfcomm.connect(self.now, handle, server_channel)?;
        Ok(())
    }

    fn on_record<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        info: RecordInfo,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        let Some(handle) = self.handle else {
            return Ok(());
        };
        if self.dlci.is_some() || matches!(self.state, SppState::Connected) {
            return Ok(());
        }
        let channel = info.server_channel.ok_or(Error::NotFound)?;
        self.begin_rfcomm(handle, channel, rfcomm)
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
            RfcommEvent::Incoming { .. } => RfcommStep::Incoming,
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

    fn on_channel_opened(&mut self, handle: ConnHandle, dlci: u8) {
        if self.handle.is_some() && self.handle != Some(handle) {
            return;
        }
        if let Some(current) = self.dlci {
            if current == dlci {
                return;
            }
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            self.emit(QueuedEvent::Error(Error::NoResources));
            return;
        }
        self.handle = Some(handle);
        self.dlci = Some(dlci);
        self.session_active = true;
        self.connect_requested = false;
        self.state = SppState::Connected;
        let Some(server_channel) = ServerChannel::new(frame::server_channel(dlci)) else {
            return;
        };
        self.emit(QueuedEvent::Connected {
            handle,
            dlci,
            server_channel,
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
