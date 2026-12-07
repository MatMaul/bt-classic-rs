//! The RFCOMM bearer adapter for the OBEX protocol core.
//!
//! RFCOMM is a byte stream, so this adapter reassembles complete OBEX packets
//! from the three-octet packet length before feeding the pure core. Outbound
//! packets are queued as complete OBEX packets and handed to RFCOMM with
//! credit-aware flow control.
//!
//! The adapter does **not** own an `RfcommSession`. An application shares one
//! `RfcommSession` per ACL link with SPP, HFP, and PBAP, forwards the RFCOMM
//! events it owns, and applies the adapter's [`RfcommObexAction`] values to that
//! shared session. This is what makes SPP and PBAP on the same link possible.
//!
//! # Framing
//!
//! `RfcommEvent::Data` may contain part of a packet, one packet, or several
//! packets. The adapter appends bytes to a bounded reassembly buffer, reads the
//! big-endian OBEX length, and consumes each complete packet. A declared length
//! below three, above the configured OBEX maximum, or beyond the buffer clears
//! the stream and reports [`Error::Malformed`] without panicking.
//!
//! # Flow control
//!
//! [`ObexRfcomm::poll_action`] yields at most one `Send` per packet. If RFCOMM
//! returns `WouldBlock`, call [`ObexRfcomm::send_complete`] with that result;
//! the packet stays queued and is returned again. Call it with `Ok(())` after a
//! successful send.

use bt_classic_core::collections::Deque;
use bt_classic_core::{
    BdAddr, ConnHandle, CoreEventHandler, Event, Instant, L2capAction, L2capEvent, LinkEvent,
    Listening, OwnerId, Registrar, SdpEvent, SecurityRequirements, SecurityState, Status, Timeline,
    Uuid, sdp::SDP_PSM,
};
use bt_classic_rfcomm::{RfcommEvent, frame};

use crate::action::{ObexAction, ObexActionSource, RfcommObexAction};
use crate::error::Error;
use crate::profile::{
    GetRequest, ObexConfig, ObexEvent, ObexRequest, ObexResponse, ObexRole, ObexState, PutRequest,
    ResponseSpec,
};
use crate::protocol::{DisconnectReason, ObexSession};
use crate::sdp::{self, Bearer, BearerPreference, Discovery, SdpAction};

/// RFCOMM bearer policy for one OBEX connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObexRfcommConfig {
    /// Bearer-neutral OBEX policy.
    pub obex: ObexConfig,
    /// Required link security, or `None` to accept any link.
    pub security: Option<SecurityRequirements>,
    /// Local RFCOMM server channel used by a server.
    pub server_channel: u8,
    /// Service UUID searched during client discovery.
    pub discovery_uuid: Uuid,
    /// Maximum SDP response size.
    pub sdp_max_bytes: u16,
    /// Bearer preference used when a record advertises both bearers.
    pub preference: BearerPreference,
}

impl ObexRfcommConfig {
    /// The default configuration.
    pub const DEFAULT: Self = Self {
        obex: ObexConfig::DEFAULT,
        security: Some(SecurityRequirements {
            authentication: true,
            encryption: true,
            mitm_protection: false,
            authorization: false,
        }),
        server_channel: 1,
        discovery_uuid: bt_classic_core::well_known::IMAGING_RESPONDER,
        sdp_max_bytes: 512,
        preference: BearerPreference::PreferRfcomm,
    };
}

impl Default for ObexRfcommConfig {
    fn default() -> Self {
        Self::DEFAULT
    }
}

#[derive(Clone, Copy, Debug)]
enum QueuedAction {
    SdpConnect(ConnHandle),
    SdpSearch(ConnHandle),
    SdpContinue(ConnHandle),
    SdpDisconnect(ConnHandle),
    Listen {
        handle: ConnHandle,
        server_channel: u8,
    },
    Connect {
        handle: ConnHandle,
        server_channel: u8,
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

enum QueuedEvent<const BODY: usize> {
    Connected {
        handle: ConnHandle,
        connection_id: u32,
        max_packet: u16,
    },
    Request {
        handle: ConnHandle,
        request: ObexRequest,
    },
    Response {
        handle: ConnHandle,
        response: ObexResponse,
    },
    Data {
        handle: ConnHandle,
        data: bt_classic_core::collections::Vec<u8, BODY>,
        end: bool,
    },
    Complete {
        handle: ConnHandle,
        response: crate::packet::ResponseCode,
    },
    Disconnected {
        handle: ConnHandle,
        reason: Status,
    },
    SecurityRequired {
        handle: ConnHandle,
        requirements: SecurityRequirements,
    },
    Error(Error),
}

/// A sans-IO OBEX connection over a shared RFCOMM session.
///
/// `PACKET` bounds both an outbound packet and the stream reassembly buffer;
/// the configured OBEX maximum packet length must not exceed it.
pub struct ObexRfcomm<
    const PACKET: usize = 512,
    const BODY: usize = 512,
    const ACTIONS: usize = 8,
    const EVENTS: usize = 8,
    const OUT: usize = 4,
> {
    role: ObexRole,
    config: ObexRfcommConfig,
    core: ObexSession<PACKET, BODY, EVENTS, OUT>,
    state: ObexState,
    handle: Option<ConnHandle>,
    addr: Option<BdAddr>,
    dlci: Option<u8>,
    security: SecurityState,
    awaiting_security: bool,
    connect_requested: bool,
    connect_channel: Option<u8>,
    listening: bool,
    discovery: Discovery,
    discovery_deadline: Option<Instant>,
    actions: Deque<QueuedAction, ACTIONS>,
    events: Deque<QueuedEvent<BODY>, EVENTS>,
    current_event: Option<QueuedEvent<BODY>>,
    rx: [u8; PACKET],
    rx_len: usize,
    send_pending: bool,
    now: Instant,
    events_dropped: u32,
}

/// The default RFCOMM OBEX adapter capacities.
pub type DefaultObexRfcomm = ObexRfcomm<512, 512, 8, 8, 4>;

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> ObexActionSource for ObexRfcomm<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    fn poll_obex_action(&mut self) -> Option<ObexAction<'_>> {
        ObexRfcomm::poll_action(self)
    }

    fn obex_send_complete(&mut self, result: Result<(), bt_classic_rfcomm::Error>) {
        ObexRfcomm::send_complete(self, result);
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> ObexRfcomm<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    /// Creates an RFCOMM OBEX adapter.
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
        if role == ObexRole::Server && !frame::is_server_channel(config.server_channel) {
            return Err(Error::InvalidParameter);
        }
        Ok(Self {
            role,
            config,
            core: ObexSession::new(role, config.obex)?,
            state: ObexState::Idle,
            handle: None,
            addr: None,
            dlci: None,
            security: SecurityState::NONE,
            awaiting_security: false,
            connect_requested: false,
            connect_channel: None,
            listening: false,
            discovery: sdp::discovery(config.discovery_uuid),
            discovery_deadline: None,
            actions: Deque::new(),
            events: Deque::new(),
            current_event: None,
            rx: [0; PACKET],
            rx_len: 0,
            send_pending: false,
            now: Instant::ZERO,
            events_dropped: 0,
        })
    }

    /// Returns the adapter configuration.
    #[must_use]
    pub const fn config(&self) -> ObexRfcommConfig {
        self.config
    }

    /// Returns the local role.
    #[must_use]
    pub const fn role(&self) -> ObexRole {
        self.role
    }

    /// Returns the adapter state.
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
    pub fn connection_id(&self) -> Option<u32> {
        self.core.connection_id()
    }

    /// Returns the peer's maximum OBEX packet length.
    #[must_use]
    pub const fn peer_max_packet(&self) -> u16 {
        self.core.peer_max_packet()
    }

    /// Returns whether the OBEX connection is established.
    #[must_use]
    pub const fn is_connected(&self) -> bool {
        self.core.is_connected()
    }

    /// Returns whether single-response mode is active.
    #[must_use]
    pub const fn srm_active(&self) -> bool {
        self.core.srm_active()
    }

    /// Returns the number of dropped events.
    #[must_use]
    pub const fn events_dropped(&self) -> u32 {
        self.events_dropped
            .saturating_add(self.core.events_dropped())
    }

    /// Returns the number of malformed packets or stream lengths observed.
    #[must_use]
    pub const fn protocol_errors(&self) -> u32 {
        self.core.protocol_errors()
    }

    /// Starts a client session by discovering the peer's service over SDP.
    pub fn connect(&mut self, now: Instant, handle: ConnHandle) -> Result<(), Error> {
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
        self.connect_channel = None;
        if !self.security_satisfied() {
            self.require_security();
            return Ok(());
        }
        self.begin_discovery(handle)
    }

    /// Starts a client session against a known RFCOMM server channel.
    pub fn connect_channel(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        server_channel: u8,
    ) -> Result<(), Error> {
        self.now = now;
        if self.role != ObexRole::Client {
            return Err(Error::UnexpectedState);
        }
        if !frame::is_server_channel(server_channel) {
            return Err(Error::InvalidParameter);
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
            self.require_security();
            return Ok(());
        }
        self.begin_connect(handle, server_channel)
    }

    /// Returns whether the adapter is accepting inbound OBEX DLCs.
    #[must_use]
    pub const fn is_listening(&self) -> bool {
        self.listening
    }

    /// Makes a server ready to accept inbound OBEX DLCs on its server channel.
    ///
    /// The shared `RfcommSession` must already be listening on the same server
    /// channel; the adapter queues a matching `Listen` action for convenience.
    pub fn listen(&mut self, now: Instant) -> Result<(), Error> {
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
                self.require_security();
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
    pub fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if self.dlci.is_none() {
            self.state = if self.role == ObexRole::Server && self.listening {
                ObexState::Listening
            } else {
                ObexState::Idle
            };
            return Ok(());
        }
        self.core.disconnect(now)?;
        self.state = ObexState::Disconnecting;
        Ok(())
    }

    /// Issues a `GET` request.
    pub fn get(
        &mut self,
        now: Instant,
        object_type: &[u8],
        image_handle: Option<&[u8]>,
        image_descriptor: Option<&[u8]>,
    ) -> Result<(), Error> {
        self.core
            .get(now, object_type, image_handle, image_descriptor)?;
        self.state = ObexState::Receiving;
        Ok(())
    }

    /// Issues a `GET` request with an explicit header set.
    pub fn get_with(&mut self, now: Instant, request: GetRequest<'_>) -> Result<(), Error> {
        self.core.get_with(now, request)?;
        self.state = ObexState::Receiving;
        Ok(())
    }

    /// Issues a `PUT` request.
    pub fn put(
        &mut self,
        now: Instant,
        name: Option<&[u8]>,
        object_type: Option<&[u8]>,
        length: Option<u32>,
        body: &[u8],
        end_of_body: bool,
    ) -> Result<(), Error> {
        self.core
            .put(now, name, object_type, length, body, end_of_body)?;
        self.state = ObexState::Receiving;
        Ok(())
    }

    /// Issues a `PUT` request with an explicit header set.
    pub fn put_with(&mut self, now: Instant, request: PutRequest<'_>) -> Result<(), Error> {
        self.core.put_with(now, request)?;
        self.state = ObexState::Receiving;
        Ok(())
    }

    /// Issues an `ABORT` request.
    pub fn abort(&mut self, now: Instant) -> Result<(), Error> {
        self.core.abort(now)?;
        self.state = ObexState::Receiving;
        Ok(())
    }

    /// Issues a `SETPATH` request.
    pub fn set_path(&mut self, now: Instant, flags: u8) -> Result<(), Error> {
        self.core.set_path(now, flags)?;
        self.state = ObexState::Receiving;
        Ok(())
    }

    /// Issues a `SETPATH` request for one directory element.
    pub fn set_path_with(
        &mut self,
        now: Instant,
        flags: u8,
        name: Option<&[u8]>,
    ) -> Result<(), Error> {
        self.core.set_path_with(now, flags, name)?;
        self.state = ObexState::Receiving;
        Ok(())
    }

    /// Answers the current server request.
    pub fn respond(
        &mut self,
        now: Instant,
        code: crate::packet::ResponseCode,
        object_type: Option<&[u8]>,
        length: Option<u32>,
        body: &[u8],
        end_of_body: bool,
    ) -> Result<(), Error> {
        self.core
            .respond(now, code, object_type, length, body, end_of_body)
    }

    /// Answers the current server request with an explicit header set.
    pub fn respond_with(&mut self, now: Instant, spec: ResponseSpec<'_>) -> Result<(), Error> {
        self.core.respond_with(now, spec)
    }

    /// Answers the current server request with an error.
    pub fn respond_error(
        &mut self,
        now: Instant,
        code: crate::packet::ResponseCode,
    ) -> Result<(), Error> {
        self.core.respond_error(now, code)
    }

    /// Consumes a core event, including link security and SDP discovery.
    pub fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error> {
        self.now = now;
        if let Some(link) = event.link() {
            return match link {
                LinkEvent::Connected { handle, addr } => self.on_connected(handle, addr),
                LinkEvent::Disconnected { handle, reason } => {
                    if self.handle.is_some() && self.handle != Some(handle) {
                        return Ok(());
                    }
                    self.core.disconnected(now, DisconnectReason::from(reason));
                    self.drain_core_events();
                    self.reset_link();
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
                L2capEvent::Opened {
                    handle,
                    cid,
                    psm,
                    direction,
                    ..
                } if psm == SDP_PSM && self.role == ObexRole::Client => {
                    self.discovery
                        .on_channel_opened(handle, cid, psm, direction);
                    self.drain_sdp()
                }
                L2capEvent::Closed { cid, .. } => {
                    if let Err(error) = self.discovery.on_channel_closed(cid).map_err(Error::from) {
                        self.emit(QueuedEvent::Error(error));
                        if matches!(self.state, ObexState::Discovering) {
                            self.state = ObexState::Idle;
                            self.discovery_deadline = None;
                        }
                    }
                    Ok(())
                }
                _ => Ok(()),
            };
        }
        let Some(sdp) = event.sdp() else {
            return Ok(());
        };
        match sdp {
            SdpEvent::ServiceRecord { attributes, .. } => {
                self.discovery.on_record(
                    sdp::parse_record_with_preference(attributes, self.config.preference)
                        .map(|info| info.bearer.is_some().then_some(info))
                        .map_err(|_| sdp::DiscoveryError::NotFound),
                );
                Ok(())
            }
            SdpEvent::More { handle } => {
                self.discovery.on_more(handle);
                self.drain_sdp()
            }
            SdpEvent::Complete { handle, .. } => {
                if !self.discovery.is_active() {
                    return Ok(());
                }
                let result = self.discovery.on_complete(handle).map_err(Error::from);
                self.drain_sdp()?;
                match result {
                    Ok(info) => match info.bearer {
                        Some(Bearer::Rfcomm { server_channel }) => {
                            self.begin_connect(handle, server_channel)
                        }
                        Some(Bearer::L2cap { .. }) | None => {
                            self.state = ObexState::Idle;
                            self.emit(QueuedEvent::Error(Error::NotFound));
                            Err(Error::NotFound)
                        }
                    },
                    Err(error) => {
                        self.state = ObexState::Idle;
                        self.emit(QueuedEvent::Error(error));
                        Err(error)
                    }
                }
            }
            SdpEvent::Error { handle, error } => {
                if !self.discovery.is_active() {
                    return Ok(());
                }
                let _ = self.discovery.on_error(handle, error);
                self.drain_sdp()?;
                self.state = ObexState::Idle;
                self.emit(QueuedEvent::Error(Error::Sdp(error)));
                Err(Error::Sdp(error))
            }
        }
    }

    /// Consumes an RFCOMM event from the application's shared session.
    ///
    /// Events for other DLCs owned by SPP or HFP are ignored.
    pub fn handle_rfcomm_event(
        &mut self,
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
                    self.require_security();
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
                self.core.set_bearer_max_packet(0);
                self.core.connected(now, u32::from(*dlci));
                self.state = ObexState::Negotiating;
                self.drain_core_events();
                Ok(())
            }
            RfcommEvent::Data { handle, dlci, data } => {
                if self.handle.is_some() && self.handle != Some(*handle) {
                    return Ok(());
                }
                if self.dlci != Some(*dlci) {
                    return Ok(());
                }
                self.feed_stream(now, data)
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
                self.core.disconnected(now, DisconnectReason::from(*reason));
                self.drain_core_events();
                self.reset_session();
                Ok(())
            }
            RfcommEvent::Credit { .. } => Ok(()),
            RfcommEvent::Error(error) => {
                let error = Error::Rfcomm(*error);
                self.emit(QueuedEvent::Error(error));
                Err(error)
            }
        }
    }

    /// Advances time-based state.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.now = now;
        if let Some(deadline) = self.discovery_deadline
            && Instant::reached(now, deadline)
        {
            self.discovery_deadline = None;
            if let Some(handle) = self.handle {
                self.discovery.abort(handle);
                let _ = self.drain_sdp();
            } else {
                self.discovery.reset();
            }
            self.state = ObexState::Idle;
            self.emit(QueuedEvent::Error(Error::Timeout));
        }
        self.core.handle_timeout(now);
        self.drain_core_events();
        self.sync_state();
    }

    /// Returns the next timer deadline.
    pub fn next_deadline(&self) -> Option<Instant> {
        match (self.discovery_deadline, self.core.next_deadline()) {
            (Some(a), Some(b)) => Some(if Instant::reached(b, a) { b } else { a }),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    /// Returns the next RFCOMM/SDP action.
    pub fn poll_action(&mut self) -> Option<ObexAction<'_>> {
        if let Some(action) = self.actions.pop_front() {
            return Some(match action {
                QueuedAction::SdpConnect(handle) => {
                    ObexAction::L2cap(L2capAction::SdpConnect { handle })
                }
                QueuedAction::SdpSearch(handle) => ObexAction::L2cap(L2capAction::SdpSearch {
                    handle,
                    pattern: self.discovery.pattern(),
                    attributes: self.discovery.attributes(),
                    max_bytes: self.config.sdp_max_bytes,
                }),
                QueuedAction::SdpContinue(handle) => {
                    ObexAction::L2cap(L2capAction::SdpContinue { handle })
                }
                QueuedAction::SdpDisconnect(handle) => {
                    ObexAction::L2cap(L2capAction::SdpDisconnect { handle })
                }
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
            let data = self.core.current_packet()?;
            return Some(ObexAction::Rfcomm(RfcommObexAction::Send { dlci, data }));
        }
        if !self.send_pending && self.core.current_packet().is_none() && self.core.take_disconnect()
        {
            return Some(ObexAction::Rfcomm(RfcommObexAction::Disconnect { dlci }));
        }
        if let Some(data) = self.core.poll_packet() {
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

    /// Commits or retries the send most recently yielded by [`Self::poll_action`].
    pub fn send_complete(&mut self, result: Result<(), bt_classic_rfcomm::Error>) {
        match result {
            Ok(()) => {
                self.core.packet_delivered();
                self.send_pending = false;
            }
            Err(bt_classic_rfcomm::Error::WouldBlock) => {
                // Keep both the core packet and the send flag for a later retry.
            }
            Err(error) => {
                self.core.packet_delivered();
                self.send_pending = false;
                self.emit(QueuedEvent::Error(Error::Rfcomm(error)));
            }
        }
    }

    /// Returns whether an action is queued.
    #[must_use]
    pub fn has_action(&self) -> bool {
        !self.actions.is_empty() || self.send_pending || self.core.current_packet().is_some()
    }

    /// Returns whether an application event is queued.
    #[must_use]
    pub fn has_event(&self) -> bool {
        !self.events.is_empty()
    }

    /// Returns the next application event.
    pub fn poll_event(&mut self) -> Option<ObexEvent<'_>> {
        self.current_event = None;
        let event = self.events.pop_front()?;
        self.current_event = Some(event);
        let event = self.current_event.as_ref()?;
        Some(match event {
            QueuedEvent::Connected {
                handle,
                connection_id,
                max_packet,
            } => ObexEvent::Connected {
                handle: *handle,
                connection_id: *connection_id,
                max_packet: *max_packet,
            },
            QueuedEvent::Request { handle, request } => ObexEvent::Request {
                handle: *handle,
                request: *request,
            },
            QueuedEvent::Response { handle, response } => ObexEvent::Response {
                handle: *handle,
                response: *response,
            },
            QueuedEvent::Data { handle, data, end } => ObexEvent::Data {
                handle: *handle,
                data: data.as_slice(),
                end: *end,
            },
            QueuedEvent::Complete { handle, response } => ObexEvent::Complete {
                handle: *handle,
                response: *response,
            },
            QueuedEvent::Disconnected { handle, reason } => ObexEvent::Disconnected {
                handle: *handle,
                reason: *reason,
            },
            QueuedEvent::SecurityRequired {
                handle,
                requirements,
            } => ObexEvent::SecurityRequired {
                handle: *handle,
                requirements: *requirements,
            },
            QueuedEvent::Error(error) => ObexEvent::Error(*error),
        })
    }

    fn feed_stream(&mut self, now: Instant, data: &[u8]) -> Result<(), Error> {
        if self.rx_len + data.len() > PACKET {
            self.rx_len = 0;
            self.emit(QueuedEvent::Error(Error::Malformed));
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
                self.emit(QueuedEvent::Error(Error::Malformed));
                break;
            }
            if self.rx_len < declared {
                break;
            }
            let mut packet = [0u8; PACKET];
            packet[..declared].copy_from_slice(&self.rx[..declared]);
            let result = self.core.received(now, &packet[..declared]);
            self.rx.copy_within(declared..self.rx_len, 0);
            self.rx_len -= declared;
            self.drain_core_events();
            self.sync_state();
            result?;
        }
        Ok(())
    }

    fn on_connected(&mut self, handle: ConnHandle, addr: BdAddr) -> Result<(), Error> {
        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        self.handle = Some(handle);
        self.addr = Some(addr);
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
            match self.connect_channel {
                Some(channel) => self.begin_connect(handle, channel)?,
                None => self.begin_discovery(handle)?,
            }
        }
        Ok(())
    }

    fn begin_discovery(&mut self, handle: ConnHandle) -> Result<(), Error> {
        self.discovery
            .start_with(handle, self.config.discovery_uuid)?;
        self.state = ObexState::Discovering;
        self.discovery_deadline = Some(self.now.wrapping_add(self.config.obex.response_timeout));
        self.drain_sdp()
    }

    fn begin_connect(&mut self, handle: ConnHandle, server_channel: u8) -> Result<(), Error> {
        self.state = ObexState::Connecting;
        self.discovery_deadline = None;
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

    fn drain_sdp(&mut self) -> Result<(), Error> {
        while let Some(action) = self.discovery.pop_action() {
            match action {
                SdpAction::Connect(handle) => self.push_action(QueuedAction::SdpConnect(handle))?,
                SdpAction::Search(handle) => self.push_action(QueuedAction::SdpSearch(handle))?,
                SdpAction::Continue(handle) => {
                    self.push_action(QueuedAction::SdpContinue(handle))?
                }
                SdpAction::Disconnect(handle) => {
                    self.push_action(QueuedAction::SdpDisconnect(handle))?
                }
            }
        }
        Ok(())
    }

    fn drain_core_events(&mut self) {
        let default_handle = self.handle;
        while let Some(event) = self.core.poll_event() {
            let Some(handle) = default_handle else {
                continue;
            };
            match event {
                crate::protocol::ObexEvent::Connected {
                    connection_id,
                    max_packet,
                    ..
                } => {
                    self.state = ObexState::Connected;
                    self.emit(QueuedEvent::Connected {
                        handle,
                        connection_id,
                        max_packet,
                    });
                }
                crate::protocol::ObexEvent::Request { request, .. } => {
                    self.emit(QueuedEvent::Request { handle, request });
                }
                crate::protocol::ObexEvent::Response { response, .. } => {
                    self.emit(QueuedEvent::Response { handle, response });
                }
                crate::protocol::ObexEvent::Data { data, end, .. } => {
                    let mut copy = bt_classic_core::collections::Vec::new();
                    if copy.extend_from_slice(data).is_ok() {
                        self.emit(QueuedEvent::Data {
                            handle,
                            data: copy,
                            end,
                        });
                    } else {
                        self.emit(QueuedEvent::Error(Error::NoResources));
                    }
                }
                crate::protocol::ObexEvent::Complete { response, .. } => {
                    self.state = ObexState::Connected;
                    self.emit(QueuedEvent::Complete { handle, response });
                }
                crate::protocol::ObexEvent::Disconnected { reason, .. } => {
                    let status = match reason {
                        DisconnectReason::Local => Status::CONNECTION_TERMINATED_BY_LOCAL_HOST,
                        DisconnectReason::Remote => Status::SUCCESS,
                        DisconnectReason::Timeout => Status::CONNECTION_TIMEOUT,
                        DisconnectReason::LinkLoss => Status::CONNECTION_TERMINATED_BY_LOCAL_HOST,
                    };
                    self.emit(QueuedEvent::Disconnected {
                        handle,
                        reason: status,
                    });
                }
                crate::protocol::ObexEvent::Error(error) => {
                    self.emit(QueuedEvent::Error(error));
                }
            }
        }
    }

    fn sync_state(&mut self) {
        if self.dlci.is_none() {
            if self.role == ObexRole::Server && self.listening {
                self.state = ObexState::Listening;
            }
            return;
        }
        self.state = match self.core.state() {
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

    fn emit(&mut self, event: QueuedEvent<BODY>) {
        if self.events.push_back(event).is_err() {
            self.events_dropped = self.events_dropped.saturating_add(1);
        }
    }

    fn security_satisfied(&self) -> bool {
        match self.config.security {
            Some(requirements) => requirements.is_satisfied_by(self.security),
            None => true,
        }
    }

    fn require_security(&mut self) {
        self.state = ObexState::WaitingForSecurity;
        if self.awaiting_security {
            return;
        }
        self.awaiting_security = true;
        if let (Some(handle), Some(requirements)) = (self.handle, self.config.security) {
            self.emit(QueuedEvent::SecurityRequired {
                handle,
                requirements,
            });
        }
    }

    fn reset_session(&mut self) {
        self.dlci = None;
        self.rx_len = 0;
        self.send_pending = false;
        self.core.set_bearer_max_packet(0);
        self.actions.clear();
        self.state = if self.role == ObexRole::Server && self.listening {
            ObexState::Listening
        } else {
            ObexState::Idle
        };
    }

    fn reset_link(&mut self) {
        self.discovery.reset();
        self.handle = None;
        self.addr = None;
        self.security = SecurityState::NONE;
        self.awaiting_security = false;
        self.connect_requested = false;
        self.connect_channel = None;
        self.discovery_deadline = None;
        self.reset_session();
        self.state = if self.listening {
            ObexState::WaitingForLink
        } else {
            ObexState::Idle
        };
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> CoreEventHandler for ObexRfcomm<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    type Error = Error;

    fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Self::Error> {
        ObexRfcomm::handle_core_event(self, now, event)
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> Registrar for ObexRfcomm<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    fn register<S: bt_classic_core::StackOps>(
        &self,
        _stack: &mut S,
        _owner: OwnerId,
    ) -> Result<(), Error> {
        // The shared RFCOMM session owns the RFCOMM PSM; the adapter owns none.
        Ok(())
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> Timeline for ObexRfcomm<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    fn handle_timeout(&mut self, now: Instant) {
        ObexRfcomm::handle_timeout(self, now);
    }

    fn next_deadline(&self) -> Option<Instant> {
        ObexRfcomm::next_deadline(self)
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> Listening for ObexRfcomm<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    fn listen(&mut self, now: Instant) -> Result<(), Error> {
        ObexRfcomm::listen(self, now)
    }

    fn is_listening(&self) -> bool {
        ObexRfcomm::is_listening(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::PacketWriter;
    use crate::packet::{self, Message};

    type TestAdapter = ObexRfcomm<512, 512, 8, 8, 8>;

    fn server() -> TestAdapter {
        TestAdapter::new(
            ObexRole::Server,
            ObexRfcommConfig {
                security: None,
                server_channel: 3,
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
                discovery_uuid: bt_classic_core::well_known::PHONEBOOK_ACCESS_PSE,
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

    #[test]
    fn security_gates_an_inbound_dlc() {
        let mut adapter = TestAdapter::new(
            ObexRole::Server,
            ObexRfcommConfig {
                security: Some(bt_classic_core::SecurityRequirements {
                    authentication: true,
                    encryption: true,
                    mitm_protection: false,
                    authorization: false,
                }),
                server_channel: 3,
                ..ObexRfcommConfig::DEFAULT
            },
        )
        .unwrap();
        adapter.listen(Instant::ZERO).unwrap();
        adapter
            .handle_rfcomm_event(
                Instant::ZERO,
                &RfcommEvent::Incoming {
                    handle: handle(),
                    dlci: dlci(),
                    server_channel: 3,
                },
            )
            .unwrap();
        assert!(matches!(
            adapter.poll_action(),
            Some(ObexAction::Rfcomm(RfcommObexAction::Reject { dlci: rejected }))
                if rejected == dlci()
        ));
        assert!(matches!(
            adapter.poll_event(),
            Some(ObexEvent::SecurityRequired { .. })
        ));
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
