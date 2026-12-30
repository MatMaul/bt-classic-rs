//! The RFCOMM bearer transport for the OBEX protocol core.
//!
//! RFCOMM is a byte stream, so [`ObexRfcommTransport`] reassembles complete OBEX
//! packets from the three-octet packet length before feeding the pure core.
//! Outbound packets are queued as complete OBEX packets and handed to RFCOMM
//! with credit-aware flow control.
//!
//! The transport does **not** own an [`ObexSession`] or an `RfcommSession`. An
//! application shares one `RfcommSession` per ACL link with SPP, HFP, and PBAP,
//! forwards the RFCOMM events it owns, and applies the transport's
//! [`RfcommObexAction`] values to that shared session. Every operation that
//! needs protocol state takes a `&mut ObexSession`, so a dual-bearer facade can
//! share one session with L2CAP.
//!
//! # Framing
//!
//! `RfcommEvent::Data` may contain part of a packet, one packet, or several
//! packets. The transport appends bytes to a bounded reassembly buffer, reads the
//! big-endian OBEX length, and consumes each complete packet. A declared length
//! below three, above the configured OBEX maximum, or beyond the buffer clears
//! the stream and reports [`Error::Malformed`] without panicking.
//!
//! # Flow control
//!
//! [`ObexRfcommTransport::poll_action`] yields at most one `Send` per packet. If
//! RFCOMM returns `WouldBlock`, call [`ObexRfcommTransport::send_complete`] with
//! that result; the packet stays queued and is returned again. Call it with
//! `Ok(())` after a successful send.

use bt_classic_core::{Event, LinkEvent, SecurityRequirements, SecurityState};
use bt_classic_rfcomm::{RfcommEvent, ServerChannel};
use bt_core::collections::Deque;
use bt_core::{BdAddr, ConnHandle, Instant, Status};

use crate::action::{ObexAction, RfcommObexAction};
use crate::error::Error;
use crate::profile::{GetRequest, ObexEvent, ObexRole, ObexState, PutRequest, ResponseSpec};
use crate::protocol::{DisconnectReason, ObexSession};

/// RFCOMM bearer policy for one OBEX connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObexRfcommConfig {
    /// Bearer-neutral OBEX policy.
    pub obex: crate::profile::ObexConfig,
    /// Required link security, or `None` to accept any link.
    pub security: Option<SecurityRequirements>,
    /// Local RFCOMM server channel used by a server.
    pub server_channel: ServerChannel,
}

impl ObexRfcommConfig {
    /// The default configuration.
    pub const DEFAULT: Self = Self {
        obex: crate::profile::ObexConfig::DEFAULT,
        security: Some(SecurityRequirements {
            authentication: true,
            encryption: true,
            mitm_protection: false,
            authorization: false,
            level: bt_classic_core::SecurityLevel::Level0,
        }),
        server_channel: ServerChannel::new(1).unwrap(),
    };
}

impl Default for ObexRfcommConfig {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[derive(Clone, Copy, Debug)]
enum QueuedAction {
    Listen {
        handle: ConnHandle,
        server_channel: ServerChannel,
    },
    Connect {
        handle: ConnHandle,
        server_channel: ServerChannel,
    },
    Accept {
        dlci: u8,
    },
    Reject {
        dlci: u8,
    },
    Disconnect {
        dlci: u8,
    },
}

/// The RFCOMM transport state for one OBEX connection.
///
/// `PACKET` bounds both an outbound packet and the stream reassembly buffer;
/// the configured OBEX maximum packet length must not exceed it. `BODY`,
/// `EVENTS`, and `OUT` describe the [`ObexSession`] this transport is used with.
pub struct ObexRfcommTransport<
    const PACKET: usize = 512,
    const BODY: usize = 512,
    const ACTIONS: usize = 8,
    const EVENTS: usize = 8,
    const OUT: usize = 4,
> {
    role: ObexRole,
    config: ObexRfcommConfig,
    state: ObexState,
    handle: Option<ConnHandle>,
    addr: Option<BdAddr>,
    dlci: Option<u8>,
    security: SecurityState,
    awaiting_security: bool,
    connect_requested: bool,
    connect_channel: Option<ServerChannel>,
    listening: bool,
    actions: Deque<QueuedAction, ACTIONS>,
    rx: [u8; PACKET],
    rx_len: usize,
    send_pending: bool,
    now: Instant,
}

/// The default RFCOMM OBEX transport.
pub type DefaultObexRfcommTransport = ObexRfcommTransport<512, 512, 8, 8, 4>;

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> ObexRfcommTransport<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    /// Creates an RFCOMM transport.
    pub fn new(role: ObexRole, config: ObexRfcommConfig) -> Result<Self, Error> {
        if PACKET < 3 || PACKET > u16::MAX as usize {
            return Err(Error::InvalidParameter);
        }
        if ACTIONS == 0 || EVENTS == 0 {
            return Err(Error::InvalidParameter);
        }
        if config.obex.max_packet as usize > PACKET {
            return Err(Error::InvalidParameter);
        }
        Ok(Self {
            role,
            config,
            state: ObexState::Idle,
            handle: None,
            addr: None,
            dlci: None,
            security: SecurityState::NONE,
            awaiting_security: false,
            connect_requested: false,
            connect_channel: None,
            listening: false,
            actions: Deque::new(),
            rx: [0; PACKET],
            rx_len: 0,
            send_pending: false,
            now: Instant::ZERO,
        })
    }

    /// Returns the transport configuration.
    #[must_use]
    pub const fn config(&self) -> ObexRfcommConfig {
        self.config
    }

    /// Returns the local role.
    #[must_use]
    pub const fn role(&self) -> ObexRole {
        self.role
    }

    /// Returns the transport state.
    #[must_use]
    pub const fn state(&self) -> ObexState {
        self.state
    }

    /// Returns the ACL connection handle.
    #[must_use]
    pub const fn handle(&self) -> Option<ConnHandle> {
        self.handle
    }

    /// Returns the peer address, once known.
    #[must_use]
    pub const fn addr(&self) -> Option<BdAddr> {
        self.addr
    }

    /// Returns the local DLCI, once open.
    #[must_use]
    pub const fn dlci(&self) -> Option<u8> {
        self.dlci
    }

    /// Returns the negotiated OBEX connection identifier.
    pub fn connection_id(&self, core: &ObexSession<PACKET, BODY, EVENTS, OUT>) -> Option<u32> {
        core.connection_id()
    }

    /// Returns the peer's maximum OBEX packet length.
    #[must_use]
    pub const fn peer_max_packet(&self, core: &ObexSession<PACKET, BODY, EVENTS, OUT>) -> u16 {
        core.peer_max_packet()
    }

    /// Returns whether the OBEX connection is established.
    #[must_use]
    pub const fn is_connected(&self, core: &ObexSession<PACKET, BODY, EVENTS, OUT>) -> bool {
        core.is_connected()
    }

    /// Returns whether single-response mode is active.
    #[must_use]
    pub const fn srm_active(&self, core: &ObexSession<PACKET, BODY, EVENTS, OUT>) -> bool {
        core.srm_active()
    }

    /// Returns the number of dropped events.
    #[must_use]
    pub const fn events_dropped(&self, core: &ObexSession<PACKET, BODY, EVENTS, OUT>) -> u32 {
        core.events_dropped()
    }

    /// Returns the number of malformed packets or stream lengths observed.
    #[must_use]
    pub const fn protocol_errors(&self, core: &ObexSession<PACKET, BODY, EVENTS, OUT>) -> u32 {
        core.protocol_errors()
    }

    /// Starts a client session against a known RFCOMM server channel.
    pub fn connect_channel(
        &mut self,
        core: &mut ObexSession<PACKET, BODY, EVENTS, OUT>,
        now: Instant,
        handle: ConnHandle,
        server_channel: ServerChannel,
    ) -> Result<(), Error> {
        self.now = now;
        if self.role != ObexRole::Client {
            return Err(Error::UnexpectedState);
        }
        if !matches!(
            self.state,
            ObexState::Idle | ObexState::WaitingForLink | ObexState::WaitingForSecurity
        ) {
            return Err(Error::UnexpectedState);
        }
        self.handle = Some(handle);
        self.connect_requested = true;
        self.connect_channel = Some(server_channel);
        if !self.security_satisfied() {
            self.require_security(core);
            return Ok(());
        }
        self.begin_connect(handle, server_channel)
    }

    /// Returns whether the transport is accepting inbound OBEX DLCs.
    #[must_use]
    pub const fn is_listening(&self) -> bool {
        self.listening
    }

    /// Makes a server ready to accept inbound OBEX DLCs on its server channel.
    ///
    /// The transport queues a `Listen` action for the shared `RfcommSession` on
    /// each link that meets the security requirements. The action stays in the
    /// queue until the application takes it or the link ends.
    pub fn listen(
        &mut self,
        core: &mut ObexSession<PACKET, BODY, EVENTS, OUT>,
        now: Instant,
    ) -> Result<(), Error> {
        self.now = now;
        if self.role != ObexRole::Server {
            return Err(Error::UnexpectedState);
        }
        if !matches!(
            self.state,
            ObexState::Idle
                | ObexState::WaitingForLink
                | ObexState::WaitingForSecurity
                | ObexState::Listening
        ) {
            return Err(Error::UnexpectedState);
        }
        self.listening = true;
        if let Some(handle) = self.handle {
            if !self.security_satisfied() {
                self.require_security(core);
                return Ok(());
            }
            self.queue_listen(handle)?;
            self.state = ObexState::Listening;
        } else {
            self.state = ObexState::WaitingForLink;
        }
        Ok(())
    }

    /// Closes the OBEX DLC.
    pub fn disconnect(
        &mut self,
        core: &mut ObexSession<PACKET, BODY, EVENTS, OUT>,
        now: Instant,
    ) -> Result<(), Error> {
        self.now = now;
        if self.dlci.is_none() {
            self.state = if self.role == ObexRole::Server && self.listening {
                ObexState::Listening
            } else {
                ObexState::Idle
            };
            return Ok(());
        }
        core.disconnect(now)?;
        self.state = ObexState::Disconnecting;
        Ok(())
    }

    /// Issues a `GET` request.
    pub fn get(
        &mut self,
        core: &mut ObexSession<PACKET, BODY, EVENTS, OUT>,
        now: Instant,
        object_type: &[u8],
        image_handle: Option<&[u8]>,
        image_descriptor: Option<&[u8]>,
    ) -> Result<(), Error> {
        core.get(now, object_type, image_handle, image_descriptor)?;
        self.state = ObexState::Receiving;
        Ok(())
    }

    /// Issues a `GET` request with an explicit header set.
    pub fn get_with(
        &mut self,
        core: &mut ObexSession<PACKET, BODY, EVENTS, OUT>,
        now: Instant,
        request: GetRequest<'_>,
    ) -> Result<(), Error> {
        core.get_with(now, request)?;
        self.state = ObexState::Receiving;
        Ok(())
    }

    /// Issues a `PUT` request.
    #[allow(clippy::too_many_arguments)]
    pub fn put(
        &mut self,
        core: &mut ObexSession<PACKET, BODY, EVENTS, OUT>,
        now: Instant,
        name: Option<&[u8]>,
        object_type: Option<&[u8]>,
        length: Option<u32>,
        body: &[u8],
        end_of_body: bool,
    ) -> Result<(), Error> {
        core.put(now, name, object_type, length, body, end_of_body)?;
        self.state = ObexState::Receiving;
        Ok(())
    }

    /// Issues a `PUT` request with an explicit header set.
    pub fn put_with(
        &mut self,
        core: &mut ObexSession<PACKET, BODY, EVENTS, OUT>,
        now: Instant,
        request: PutRequest<'_>,
    ) -> Result<(), Error> {
        core.put_with(now, request)?;
        self.state = ObexState::Receiving;
        Ok(())
    }

    /// Issues an `ABORT` request.
    pub fn abort(
        &mut self,
        core: &mut ObexSession<PACKET, BODY, EVENTS, OUT>,
        now: Instant,
    ) -> Result<(), Error> {
        core.abort(now)?;
        self.state = ObexState::Receiving;
        Ok(())
    }

    /// Issues a `SETPATH` request.
    pub fn set_path(
        &mut self,
        core: &mut ObexSession<PACKET, BODY, EVENTS, OUT>,
        now: Instant,
        flags: u8,
    ) -> Result<(), Error> {
        core.set_path(now, flags)?;
        self.state = ObexState::Receiving;
        Ok(())
    }

    /// Issues a `SETPATH` request for one directory element.
    pub fn set_path_with(
        &mut self,
        core: &mut ObexSession<PACKET, BODY, EVENTS, OUT>,
        now: Instant,
        flags: u8,
        name: Option<&[u8]>,
    ) -> Result<(), Error> {
        core.set_path_with(now, flags, name)?;
        self.state = ObexState::Receiving;
        Ok(())
    }

    /// Answers the current server request.
    #[allow(clippy::too_many_arguments)]
    pub fn respond(
        &mut self,
        core: &mut ObexSession<PACKET, BODY, EVENTS, OUT>,
        now: Instant,
        code: crate::packet::ResponseCode,
        object_type: Option<&[u8]>,
        length: Option<u32>,
        body: &[u8],
        end_of_body: bool,
    ) -> Result<(), Error> {
        core.respond(now, code, object_type, length, body, end_of_body)
    }

    /// Answers the current server request with an explicit header set.
    pub fn respond_with(
        &mut self,
        core: &mut ObexSession<PACKET, BODY, EVENTS, OUT>,
        now: Instant,
        spec: ResponseSpec<'_>,
    ) -> Result<(), Error> {
        core.respond_with(now, spec)
    }

    /// Answers the current server request with an error.
    pub fn respond_error(
        &mut self,
        core: &mut ObexSession<PACKET, BODY, EVENTS, OUT>,
        now: Instant,
        code: crate::packet::ResponseCode,
    ) -> Result<(), Error> {
        core.respond_error(now, code)
    }

    /// Consumes a core event, including link security.
    pub fn handle_core_event(
        &mut self,
        core: &mut ObexSession<PACKET, BODY, EVENTS, OUT>,
        now: Instant,
        event: &Event<'_>,
    ) -> Result<(), Error> {
        self.now = now;
        if let Some(link) = event.link() {
            return match link {
                LinkEvent::Connected { handle, addr } => self.on_connected(core, handle, addr),
                LinkEvent::Disconnected { handle, reason } => {
                    if self.handle.is_some() && self.handle != Some(handle) {
                        return Ok(());
                    }
                    core.disconnected(now, DisconnectReason::from(reason));
                    self.reset_link(core);
                    Ok(())
                }
                LinkEvent::SecurityState { handle, state } => self.on_security(handle, state),
                LinkEvent::SecurityRequired {
                    handle,
                    requirements,
                } => {
                    if self.handle.is_some() && self.handle != Some(handle) {
                        return Ok(());
                    }
                    self.awaiting_security = true;
                    core.raise_security_required(u32::from(handle.raw()), requirements);
                    Ok(())
                }
            };
        }
        Ok(())
    }

    /// Consumes an RFCOMM event from the application's shared session.
    ///
    /// Events for other DLCs owned by SPP or HFP are ignored.
    pub fn handle_rfcomm_event(
        &mut self,
        core: &mut ObexSession<PACKET, BODY, EVENTS, OUT>,
        now: Instant,
        event: &RfcommEvent<'_>,
    ) -> Result<(), Error> {
        self.now = now;
        match event {
            RfcommEvent::Connected { handle, .. } => {
                if self.handle.is_none() {
                    self.handle = Some(*handle);
                }
                Ok(())
            }
            RfcommEvent::Incoming {
                handle,
                dlci,
                server_channel,
            } => {
                if self.role != ObexRole::Server
                    || !self.listening
                    || self.dlci.is_some()
                    || *server_channel != self.config.server_channel
                {
                    self.push_action(QueuedAction::Reject { dlci: *dlci })?;
                    return Ok(());
                }
                if self.handle.is_some() && self.handle != Some(*handle) {
                    self.push_action(QueuedAction::Reject { dlci: *dlci })?;
                    return Ok(());
                }
                self.handle = Some(*handle);
                if !self.security_satisfied() {
                    self.require_security(core);
                    self.push_action(QueuedAction::Reject { dlci: *dlci })?;
                    return Ok(());
                }
                self.state = ObexState::Connecting;
                self.push_action(QueuedAction::Accept { dlci: *dlci })
            }
            RfcommEvent::ChannelOpened { handle, dlci } => {
                if self.handle.is_some() && self.handle != Some(*handle) {
                    return Ok(());
                }
                if let Some(current) = self.dlci {
                    if current != *dlci {
                        self.push_action(QueuedAction::Disconnect { dlci: *dlci })?;
                    }
                    return Ok(());
                }
                self.handle = Some(*handle);
                self.dlci = Some(*dlci);
                self.rx_len = 0;
                self.send_pending = false;
                core.set_bearer_max_packet(0);
                core.connected_with_link(now, u32::from(handle.raw()), u32::from(*dlci));
                self.state = ObexState::Negotiating;
                Ok(())
            }
            RfcommEvent::Data { handle, dlci, data } => {
                if self.handle.is_some() && self.handle != Some(*handle) {
                    return Ok(());
                }
                if self.dlci != Some(*dlci) {
                    return Ok(());
                }
                self.feed_stream(core, now, data)
            }
            RfcommEvent::Closed {
                handle,
                dlci,
                reason,
            } => {
                if *dlci != 0 && self.dlci != Some(*dlci) {
                    return Ok(());
                }
                if self.handle.is_some() && self.handle != Some(*handle) {
                    return Ok(());
                }
                core.disconnected(now, DisconnectReason::from(*reason));
                self.reset_session(core);
                Ok(())
            }
            RfcommEvent::Credit { .. } => Ok(()),
            RfcommEvent::Error(error) => {
                let error = Error::Rfcomm(*error);
                core.report_error(error);
                Err(error)
            }
        }
    }

    /// Advances time-based state.
    pub fn handle_timeout(
        &mut self,
        core: &mut ObexSession<PACKET, BODY, EVENTS, OUT>,
        now: Instant,
    ) {
        self.now = now;
        core.handle_timeout(now);
        self.sync_state(core);
    }

    /// Returns the next timer deadline.
    pub fn next_deadline(&self, core: &ObexSession<PACKET, BODY, EVENTS, OUT>) -> Option<Instant> {
        core.next_deadline()
    }

    /// Returns the next RFCOMM action.
    pub fn poll_action<'a>(
        &'a mut self,
        core: &'a mut ObexSession<PACKET, BODY, EVENTS, OUT>,
    ) -> Option<ObexAction<'a>> {
        if let Some(action) = self.actions.pop_front() {
            return Some(match action {
                QueuedAction::Listen {
                    handle,
                    server_channel,
                } => ObexAction::Rfcomm(RfcommObexAction::Listen {
                    handle,
                    server_channel,
                }),
                QueuedAction::Connect {
                    handle,
                    server_channel,
                } => ObexAction::Rfcomm(RfcommObexAction::Connect {
                    handle,
                    server_channel,
                }),
                QueuedAction::Accept { dlci } => {
                    ObexAction::Rfcomm(RfcommObexAction::Accept { dlci })
                }
                QueuedAction::Reject { dlci } => {
                    ObexAction::Rfcomm(RfcommObexAction::Reject { dlci })
                }
                QueuedAction::Disconnect { dlci } => {
                    ObexAction::Rfcomm(RfcommObexAction::Disconnect { dlci })
                }
            });
        }

        let dlci = self.dlci?;
        if self.send_pending {
            let data = core.current_packet()?;
            return Some(ObexAction::Rfcomm(RfcommObexAction::Send { dlci, data }));
        }
        if !self.send_pending && core.current_packet().is_none() && core.take_disconnect() {
            return Some(ObexAction::Rfcomm(RfcommObexAction::Disconnect { dlci }));
        }
        if let Some(data) = core.poll_packet() {
            self.send_pending = true;
            return Some(ObexAction::Rfcomm(RfcommObexAction::Send { dlci, data }));
        }
        None
    }

    /// Queues a rejection for an inbound DLC owned by another profile.
    ///
    /// Composed servers use this when a DLC arrives on the PBAP/RFCOMM server
    /// channel while the facade already has an active L2CAP session.
    pub fn reject_dlci(&mut self, dlci: u8) -> Result<(), Error> {
        self.push_action(QueuedAction::Reject { dlci })
    }

    /// Commits or retries the send most recently yielded by
    /// [`Self::poll_action`].
    pub fn send_complete(
        &mut self,
        core: &mut ObexSession<PACKET, BODY, EVENTS, OUT>,
        result: Result<(), bt_classic_rfcomm::Error>,
    ) {
        match result {
            Ok(()) => {
                core.packet_delivered();
                self.send_pending = false;
            }
            Err(bt_classic_rfcomm::Error::WouldBlock) => {
                // Keep both the core packet and the send flag for a later retry.
            }
            Err(error) => {
                core.packet_delivered();
                self.send_pending = false;
                core.report_error(Error::Rfcomm(error));
            }
        }
    }

    /// Returns whether an action is queued.
    #[must_use]
    pub fn has_action(&self, core: &ObexSession<PACKET, BODY, EVENTS, OUT>) -> bool {
        !self.actions.is_empty() || self.send_pending || core.current_packet().is_some()
    }

    /// Returns whether an application event is queued.
    #[must_use]
    pub fn has_event(&self, core: &ObexSession<PACKET, BODY, EVENTS, OUT>) -> bool {
        core.has_event()
    }

    /// Returns the next application event.
    pub fn poll_event<'a>(
        &'a mut self,
        core: &'a mut ObexSession<PACKET, BODY, EVENTS, OUT>,
    ) -> Option<ObexEvent<'a>> {
        let fallback = self.handle;
        let event = core.poll_event()?;
        Some(match event {
            crate::protocol::ObexEvent::Connected {
                link_id,
                connection_id,
                max_packet,
            } => ObexEvent::Connected {
                handle: link_handle(link_id, fallback)?,
                connection_id,
                max_packet,
            },
            crate::protocol::ObexEvent::Request { link_id, request } => ObexEvent::Request {
                handle: link_handle(link_id, fallback)?,
                request,
            },
            crate::protocol::ObexEvent::Response { link_id, response } => ObexEvent::Response {
                handle: link_handle(link_id, fallback)?,
                response,
            },
            crate::protocol::ObexEvent::Data { link_id, data, end } => ObexEvent::Data {
                handle: link_handle(link_id, fallback)?,
                data,
                end,
            },
            crate::protocol::ObexEvent::Complete { link_id, response } => ObexEvent::Complete {
                handle: link_handle(link_id, fallback)?,
                response,
            },
            crate::protocol::ObexEvent::Disconnected { link_id, reason } => {
                ObexEvent::Disconnected {
                    handle: link_handle(link_id, fallback)?,
                    reason: disconnect_status(reason),
                }
            }
            crate::protocol::ObexEvent::SecurityRequired {
                link_id,
                requirements,
            } => ObexEvent::SecurityRequired {
                handle: link_handle(link_id, fallback)?,
                requirements,
            },
            crate::protocol::ObexEvent::Error(error) => ObexEvent::Error(error),
        })
    }

    fn feed_stream(
        &mut self,
        core: &mut ObexSession<PACKET, BODY, EVENTS, OUT>,
        now: Instant,
        data: &[u8],
    ) -> Result<(), Error> {
        if self.rx_len + data.len() > PACKET {
            self.rx_len = 0;
            core.report_error(Error::Malformed);
            return Ok(());
        }
        self.rx[self.rx_len..self.rx_len + data.len()].copy_from_slice(data);
        self.rx_len += data.len();

        loop {
            if self.rx_len < 3 {
                break;
            }
            let declared = usize::from(u16::from_be_bytes([self.rx[1], self.rx[2]]));
            if declared < 3
                || declared > PACKET
                || declared > usize::from(self.config.obex.max_packet)
            {
                self.rx_len = 0;
                core.report_error(Error::Malformed);
                break;
            }
            if self.rx_len < declared {
                break;
            }
            let mut packet = [0u8; PACKET];
            packet[..declared].copy_from_slice(&self.rx[..declared]);
            let result = core.received(now, &packet[..declared]);
            self.rx.copy_within(declared..self.rx_len, 0);
            self.rx_len -= declared;
            self.sync_state(core);
            result?;
        }
        Ok(())
    }

    fn on_connected(
        &mut self,
        core: &mut ObexSession<PACKET, BODY, EVENTS, OUT>,
        handle: ConnHandle,
        addr: BdAddr,
    ) -> Result<(), Error> {
        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        self.handle = Some(handle);
        self.addr = Some(addr);
        // Security requested for another link does not count for this one.
        self.awaiting_security = false;
        if !self.security_satisfied() {
            self.require_security(core);
            return Ok(());
        }
        self.link_ready()
    }

    fn on_security(&mut self, handle: ConnHandle, state: SecurityState) -> Result<(), Error> {
        // The state of another link says nothing about the next one.
        if self.handle != Some(handle) {
            return Ok(());
        }
        self.security = state;
        if self.awaiting_security && self.security_satisfied() {
            self.awaiting_security = false;
            self.link_ready()?;
        }
        Ok(())
    }

    fn link_ready(&mut self) -> Result<(), Error> {
        let Some(handle) = self.handle else {
            return Ok(());
        };
        if self.role == ObexRole::Server && self.listening {
            self.queue_listen(handle)?;
            self.state = ObexState::Listening;
        }
        if self.role == ObexRole::Client && self.connect_requested {
            self.connect_requested = false;
            if let Some(channel) = self.connect_channel {
                self.begin_connect(handle, channel)?;
            }
        }
        Ok(())
    }

    fn begin_connect(
        &mut self,
        handle: ConnHandle,
        server_channel: ServerChannel,
    ) -> Result<(), Error> {
        self.state = ObexState::Connecting;
        self.push_action(QueuedAction::Connect {
            handle,
            server_channel,
        })
    }

    fn queue_listen(&mut self, handle: ConnHandle) -> Result<(), Error> {
        let server_channel = self.config.server_channel;
        let already = (&self.actions).into_iter().any(|action| {
            matches!(
                action,
                QueuedAction::Listen {
                    handle: queued_handle,
                    server_channel: queued_channel,
                } if *queued_handle == handle && *queued_channel == server_channel
            )
        });
        if already {
            return Ok(());
        }
        self.push_action(QueuedAction::Listen {
            handle,
            server_channel,
        })
    }

    fn sync_state(&mut self, core: &ObexSession<PACKET, BODY, EVENTS, OUT>) {
        if self.dlci.is_none() {
            if self.role == ObexRole::Server && self.listening {
                self.state = ObexState::Listening;
            }
            return;
        }
        self.state = match core.state() {
            ObexState::Negotiating => ObexState::Negotiating,
            ObexState::Connected => ObexState::Connected,
            ObexState::Receiving => ObexState::Receiving,
            ObexState::Disconnecting => ObexState::Disconnecting,
            _ => self.state,
        };
    }

    fn push_action(&mut self, action: QueuedAction) -> Result<(), Error> {
        self.actions
            .push_back(action)
            .map_err(|_| Error::NoResources)
    }

    fn security_satisfied(&self) -> bool {
        match self.config.security {
            Some(requirements) => requirements.is_satisfied_by(self.security),
            None => true,
        }
    }

    fn require_security(&mut self, core: &mut ObexSession<PACKET, BODY, EVENTS, OUT>) {
        self.state = ObexState::WaitingForSecurity;
        if self.awaiting_security {
            return;
        }
        self.awaiting_security = true;
        if let (Some(handle), Some(requirements)) = (self.handle, self.config.security) {
            core.raise_security_required(u32::from(handle.raw()), requirements);
        }
    }

    fn reset_session(&mut self, core: &mut ObexSession<PACKET, BODY, EVENTS, OUT>) {
        self.dlci = None;
        self.rx_len = 0;
        self.send_pending = false;
        core.set_bearer_max_packet(0);
        // A `Listen` is for the ACL link, and that may still be up.
        self.actions
            .retain(|action| matches!(action, QueuedAction::Listen { .. }));
        self.state = if self.role == ObexRole::Server && self.listening {
            ObexState::Listening
        } else {
            ObexState::Idle
        };
    }

    fn reset_link(&mut self, core: &mut ObexSession<PACKET, BODY, EVENTS, OUT>) {
        self.handle = None;
        self.addr = None;
        self.security = SecurityState::NONE;
        self.awaiting_security = false;
        self.connect_requested = false;
        self.connect_channel = None;
        self.reset_session(core);
        self.actions.clear();
        self.state = if self.listening {
            ObexState::WaitingForLink
        } else {
            ObexState::Idle
        };
    }
}

fn disconnect_status(reason: DisconnectReason) -> Status {
    match reason {
        DisconnectReason::Local | DisconnectReason::LinkLoss => {
            Status::CONNECTION_TERMINATED_BY_LOCAL_HOST
        }
        DisconnectReason::Remote => Status::SUCCESS,
        DisconnectReason::Timeout => Status::CONNECTION_TIMEOUT,
    }
}

fn link_handle(link_id: u32, fallback: Option<ConnHandle>) -> Option<ConnHandle> {
    u16::try_from(link_id)
        .ok()
        .and_then(ConnHandle::new)
        .or(fallback)
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::ObexRequest;
    use crate::header::PacketWriter;
    use crate::packet::{self, Message};
    use bt_classic_core::{EncryptionEnabled, SecurityRequirements};
    use bt_classic_rfcomm::frame;
    use bt_core::Role;

    struct TestAdapter {
        core: ObexSession<512, 512, 8, 8>,
        transport: ObexRfcommTransport<512, 512, 8, 8, 8>,
    }

    impl TestAdapter {
        fn new(role: ObexRole, config: ObexRfcommConfig) -> Result<Self, Error> {
            let core = ObexSession::new(role, config.obex)?;
            let transport = ObexRfcommTransport::new(role, config)?;
            Ok(Self { core, transport })
        }

        fn state(&self) -> ObexState {
            self.transport.state()
        }

        fn dlci(&self) -> Option<u8> {
            self.transport.dlci()
        }

        fn listen(&mut self, now: Instant) -> Result<(), Error> {
            self.transport.listen(&mut self.core, now)
        }

        fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error> {
            self.transport.handle_core_event(&mut self.core, now, event)
        }

        fn handle_rfcomm_event(
            &mut self,
            now: Instant,
            event: &RfcommEvent<'_>,
        ) -> Result<(), Error> {
            self.transport
                .handle_rfcomm_event(&mut self.core, now, event)
        }

        fn poll_action(&mut self) -> Option<ObexAction<'_>> {
            self.transport.poll_action(&mut self.core)
        }

        fn send_complete(&mut self, result: Result<(), bt_classic_rfcomm::Error>) {
            self.transport.send_complete(&mut self.core, result);
        }

        fn poll_event(&mut self) -> Option<ObexEvent<'_>> {
            self.transport.poll_event(&mut self.core)
        }
    }

    fn server() -> TestAdapter {
        TestAdapter::new(
            ObexRole::Server,
            ObexRfcommConfig {
                security: None,
                server_channel: ServerChannel::new(3).unwrap(),
                ..ObexRfcommConfig::DEFAULT
            },
        )
        .unwrap()
    }

    fn client() -> TestAdapter {
        TestAdapter::new(
            ObexRole::Client,
            ObexRfcommConfig {
                security: None,
                ..ObexRfcommConfig::DEFAULT
            },
        )
        .unwrap()
    }

    fn handle() -> ConnHandle {
        ConnHandle::new(1).unwrap()
    }

    fn dlci() -> u8 {
        frame::dlci_for(3, false)
    }

    fn open_server(adapter: &mut TestAdapter) {
        adapter
            .handle_rfcomm_event(
                Instant::ZERO,
                &RfcommEvent::ChannelOpened {
                    handle: handle(),
                    dlci: dlci(),
                },
            )
            .unwrap();
    }

    fn connect_packet(buffer: &mut [u8]) -> usize {
        let mut writer = PacketWriter::request(buffer, packet::opcode::CONNECT).unwrap();
        writer.push(&[packet::VERSION, 0, 0x02, 0x00]).unwrap();
        writer.finish().unwrap().len()
    }

    fn get_packet(buffer: &mut [u8]) -> usize {
        let mut writer = PacketWriter::request(buffer, packet::opcode::GET_FINAL).unwrap();
        writer.add_connection_id(u32::from(dlci())).unwrap();
        writer.add_type(b"x-bt/phonebook").unwrap();
        writer.finish().unwrap().len()
    }

    fn feed(adapter: &mut TestAdapter, data: &[u8]) {
        adapter
            .handle_rfcomm_event(
                Instant::ZERO,
                &RfcommEvent::Data {
                    handle: handle(),
                    dlci: dlci(),
                    data,
                },
            )
            .unwrap();
    }

    #[test]
    fn reassembles_a_packet_split_at_every_byte_boundary() {
        let mut buffer = [0u8; 64];
        let length = get_packet(&mut buffer);
        let packet = &buffer[..length];
        for split in 0..=length {
            let mut adapter = server();
            open_server(&mut adapter);
            let mut connect = [0u8; 64];
            let connect_len = connect_packet(&mut connect);
            feed(&mut adapter, &connect[..connect_len]);
            if let Some(ObexEvent::Connected { .. }) = adapter.poll_event() {
            } else {
                panic!("connect was not parsed");
            }

            feed(&mut adapter, &packet[..split]);
            feed(&mut adapter, &packet[split..]);
            assert!(
                matches!(
                    adapter.poll_event(),
                    Some(ObexEvent::Request {
                        request: ObexRequest {
                            operation: crate::profile::ObexOperation::Get { .. },
                            ..
                        },
                        ..
                    })
                ),
                "split at {split} did not produce a request"
            );
        }
    }

    #[test]
    fn coalesces_several_packets_in_one_event() {
        let mut adapter = server();
        open_server(&mut adapter);
        let mut connect = [0u8; 64];
        let mut get = [0u8; 64];
        let connect_len = connect_packet(&mut connect);
        let get_len = get_packet(&mut get);
        let mut stream = [0u8; 128];
        stream[..connect_len].copy_from_slice(&connect[..connect_len]);
        stream[connect_len..connect_len + get_len].copy_from_slice(&get[..get_len]);
        feed(&mut adapter, &stream[..connect_len + get_len]);
        assert!(matches!(
            adapter.poll_event(),
            Some(ObexEvent::Connected { .. })
        ));
        assert!(matches!(
            adapter.poll_event(),
            Some(ObexEvent::Request {
                request: ObexRequest {
                    operation: crate::profile::ObexOperation::Get { .. },
                    ..
                },
                ..
            })
        ));
    }

    #[test]
    fn partial_header_and_body_wait_for_more_bytes() {
        let mut adapter = server();
        open_server(&mut adapter);
        let mut connect = [0u8; 64];
        let connect_len = connect_packet(&mut connect);
        feed(&mut adapter, &connect[..2]);
        assert!(adapter.poll_event().is_none());
        feed(&mut adapter, &connect[2..connect_len]);
        assert!(matches!(
            adapter.poll_event(),
            Some(ObexEvent::Connected { .. })
        ));
    }

    #[test]
    fn malformed_and_oversized_lengths_are_rejected() {
        let mut adapter = server();
        open_server(&mut adapter);
        feed(&mut adapter, &[0x83, 0x00, 0x02]);
        assert!(matches!(
            adapter.poll_event(),
            Some(ObexEvent::Error(Error::Malformed))
        ));
        feed(&mut adapter, &[0x83, 0xff, 0xff]);
        assert!(matches!(
            adapter.poll_event(),
            Some(ObexEvent::Error(Error::Malformed))
        ));
    }

    #[test]
    fn disconnect_mid_packet_cleans_up_without_panicking() {
        let mut adapter = server();
        open_server(&mut adapter);
        let mut connect = [0u8; 64];
        let connect_len = connect_packet(&mut connect);
        feed(&mut adapter, &connect[..connect_len]);
        while adapter.poll_event().is_some() {}
        feed(&mut adapter, &connect[..connect_len / 2]);
        adapter
            .handle_rfcomm_event(
                Instant::from_micros(1),
                &RfcommEvent::Closed {
                    handle: handle(),
                    dlci: dlci(),
                    reason: Status::CONNECTION_TERMINATED_BY_LOCAL_HOST,
                },
            )
            .unwrap();
        assert_eq!(adapter.state(), ObexState::Idle);
        assert!(adapter.dlci().is_none());
    }

    fn secured_server() -> TestAdapter {
        let mut adapter = TestAdapter::new(
            ObexRole::Server,
            ObexRfcommConfig {
                security: Some(SecurityRequirements {
                    authentication: true,
                    encryption: true,
                    ..SecurityRequirements::NONE
                }),
                server_channel: ServerChannel::new(3).unwrap(),
                ..ObexRfcommConfig::DEFAULT
            },
        )
        .unwrap();
        adapter.listen(Instant::ZERO).unwrap();
        adapter
    }

    /// Requests the server channel and returns whether the server accepts it.
    fn accepts(adapter: &mut TestAdapter, handle: ConnHandle) -> bool {
        adapter
            .handle_rfcomm_event(
                Instant::ZERO,
                &RfcommEvent::Incoming {
                    handle,
                    dlci: dlci(),
                    server_channel: ServerChannel::new(3).unwrap(),
                },
            )
            .unwrap();
        loop {
            match adapter.poll_action() {
                Some(ObexAction::Rfcomm(RfcommObexAction::Listen { .. })) => {}
                Some(ObexAction::Rfcomm(RfcommObexAction::Accept { dlci: answered })) => {
                    assert_eq!(answered, dlci());
                    return true;
                }
                Some(ObexAction::Rfcomm(RfcommObexAction::Reject { dlci: answered })) => {
                    assert_eq!(answered, dlci());
                    return false;
                }
                _ => panic!("the request was not answered"),
            }
        }
    }

    #[test]
    fn security_gates_an_inbound_dlc() {
        let mut adapter = secured_server();
        assert!(!accepts(&mut adapter, handle()));
        assert!(matches!(
            adapter.poll_event(),
            Some(ObexEvent::SecurityRequired { .. })
        ));
    }

    fn link_up(adapter: &mut TestAdapter, handle: ConnHandle) {
        let connected = Event::Connected {
            handle,
            addr: BdAddr::new([handle.raw() as u8; 6]),
            role: Role::Peripheral,
            encryption: EncryptionEnabled::Off,
        };
        adapter
            .handle_core_event(Instant::ZERO, &connected)
            .unwrap();
    }

    fn secure(adapter: &mut TestAdapter, handle: ConnHandle) {
        let secured = Event::EncryptionChanged {
            handle,
            status: Status::SUCCESS,
            encryption: EncryptionEnabled::OnAesCcm,
            key_size: Some(16),
            security: SecurityState {
                authenticated: true,
                encryption: EncryptionEnabled::OnAesCcm,
                key_size: 16,
                ..SecurityState::NONE
            },
        };
        adapter.handle_core_event(Instant::ZERO, &secured).unwrap();
    }

    fn link_down(adapter: &mut TestAdapter, handle: ConnHandle) {
        let disconnected = Event::Disconnected {
            handle,
            addr: BdAddr::NULL,
            reason: Status::REMOTE_USER_TERMINATED_CONNECTION,
        };
        adapter
            .handle_core_event(Instant::ZERO, &disconnected)
            .unwrap();
    }

    #[test]
    fn listening_survives_a_multiplexer_that_closes_at_once() {
        let closed = RfcommEvent::Closed {
            handle: handle(),
            dlci: 0,
            reason: Status::REMOTE_USER_TERMINATED_CONNECTION,
        };
        let mut adapter = secured_server();
        link_up(&mut adapter, handle());
        secure(&mut adapter, handle());
        // The application has not applied the action yet.
        adapter.handle_rfcomm_event(Instant::ZERO, &closed).unwrap();
        assert!(matches!(
            adapter.poll_action(),
            Some(ObexAction::Rfcomm(RfcommObexAction::Listen { .. }))
        ));
        // The session keeps the registration, so once is enough.
        adapter.handle_rfcomm_event(Instant::ZERO, &closed).unwrap();
        assert!(adapter.poll_action().is_none());
    }

    #[test]
    fn a_queued_listen_ends_with_the_link() {
        let mut adapter = secured_server();
        link_up(&mut adapter, handle());
        secure(&mut adapter, handle());
        link_down(&mut adapter, handle());
        assert!(adapter.poll_action().is_none());
    }

    #[test]
    fn the_security_of_another_link_does_not_count() {
        // The first link ends while a second one is up. The second one is secured,
        // and then a third device connects.
        let [first, second, third] = [1, 2, 3].map(|raw| ConnHandle::new(raw).unwrap());
        let mut adapter = secured_server();
        link_up(&mut adapter, first);
        secure(&mut adapter, first);
        link_up(&mut adapter, second);
        link_down(&mut adapter, first);
        secure(&mut adapter, second);
        link_up(&mut adapter, third);
        assert!(!accepts(&mut adapter, third));
        secure(&mut adapter, third);
        assert!(accepts(&mut adapter, third));
    }

    #[test]
    fn would_block_retries_the_same_packet() {
        let mut adapter = client();
        adapter
            .handle_rfcomm_event(
                Instant::ZERO,
                &RfcommEvent::ChannelOpened {
                    handle: handle(),
                    dlci: dlci(),
                },
            )
            .unwrap();
        let first = match adapter.poll_action() {
            Some(ObexAction::Rfcomm(RfcommObexAction::Send { data, .. })) => data.to_vec(),
            other => panic!("expected send, got {other:?}"),
        };
        assert_eq!(
            Message::parse(&first).unwrap().request_opcode(),
            packet::RequestOpcode::Connect
        );
        adapter.send_complete(Err(bt_classic_rfcomm::Error::WouldBlock));
        let retry = match adapter.poll_action() {
            Some(ObexAction::Rfcomm(RfcommObexAction::Send { data, .. })) => data.to_vec(),
            other => panic!("expected retry, got {other:?}"),
        };
        assert_eq!(retry, first);
        adapter.send_complete(Ok(()));
        assert!(adapter.poll_action().is_none());
    }
}
