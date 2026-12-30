//! The transport-independent OBEX/GOEP protocol state machine.
//!
//! [`ObexSession`] owns only OBEX semantics: operation tracking, header and
//! application-parameter handling, body streaming, SRM/SRMP, continuation, and
//! response timeouts. It knows nothing about L2CAP, RFCOMM, channels, or
//! connection handles. A bearer adapter reports a ready link with
//! [`ObexSession::connected`], feeds complete OBEX packets to
//! [`ObexSession::received`], and drains [`ObexSession::poll_packet`] as bearer
//! data.
//!
//! The RFCOMM adapter is responsible for stream reassembly; the L2CAP adapter
//! maps one SDU to one packet. Both therefore call `received` with exactly one
//! complete OBEX packet.

use bt_classic_core::SecurityRequirements;
use bt_core::collections::{Deque, Vec};
use bt_core::{Instant, Status};

use crate::error::Error;
use crate::header::{self, Bytes, PacketWriter};
use crate::packet::{self, ConnectParams, Message, RequestOpcode, ResponseCode, VERSION};
use crate::profile::{
    GetRequest, MAX_IMAGE_HANDLE, MAX_NAME, MAX_OBJECT_TYPE, ObexConfig, ObexHeaders,
    ObexOperation, ObexRequest, ObexResponse, ObexRole, ObexState, PutRequest, ResponseSpec,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SrmState {
    Disabled,
    Requested,
    Waiting,
    Active,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClientOperation {
    Disconnect,
    Get,
    Put,
    Abort,
    SetPath,
}

struct ActiveOperation {
    kind: ClientOperation,
    first_request: bool,
    deadline: Instant,
}

struct OutMessage<const N: usize> {
    len: u16,
    data: [u8; N],
}

impl<const N: usize> OutMessage<N> {
    fn new(data: &[u8]) -> Result<Self, Error> {
        if data.len() > N || data.len() > u16::MAX as usize {
            return Err(Error::NoResources);
        }
        let mut message = Self {
            len: data.len() as u16,
            data: [0; N],
        };
        message.data[..data.len()].copy_from_slice(data);
        Ok(message)
    }

    fn as_slice(&self) -> &[u8] {
        &self.data[..usize::from(self.len)]
    }
}

/// A transport-neutral disconnection reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum DisconnectReason {
    /// The local application closed the session.
    Local,
    /// The peer closed the session.
    Remote,
    /// The bearer or ACL link was lost.
    LinkLoss,
    /// A protocol procedure timed out.
    Timeout,
}

impl From<Status> for DisconnectReason {
    fn from(status: Status) -> Self {
        if status == Status::SUCCESS {
            Self::Remote
        } else {
            Self::LinkLoss
        }
    }
}

enum QueuedEvent<const BODY: usize> {
    Connected {
        link_id: u32,
        connection_id: u32,
        max_packet: u16,
    },
    Request {
        link_id: u32,
        request: ObexRequest,
    },
    Response {
        link_id: u32,
        response: ObexResponse,
    },
    Data {
        link_id: u32,
        data: Vec<u8, BODY>,
        end: bool,
    },
    Complete {
        link_id: u32,
        response: ResponseCode,
    },
    Disconnected {
        link_id: u32,
        reason: DisconnectReason,
    },
    SecurityRequired {
        link_id: u32,
        requirements: SecurityRequirements,
    },
    Error(Error),
}

/// An application-visible event from the pure OBEX core.
///
/// `link_id` is the opaque value supplied to [`ObexSession::connected`]; an
/// adapter maps it to its own connection handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObexEvent<'a> {
    /// The OBEX connection is established.
    Connected {
        /// Opaque bearer link identifier.
        link_id: u32,
        /// Server-assigned connection identifier.
        connection_id: u32,
        /// Peer's maximum OBEX packet length.
        max_packet: u16,
    },
    /// The peer sent a request.
    Request {
        /// Opaque bearer link identifier.
        link_id: u32,
        /// The request.
        request: ObexRequest,
    },
    /// The peer answered a request.
    Response {
        /// Opaque bearer link identifier.
        link_id: u32,
        /// The response.
        response: ObexResponse,
    },
    /// A body chunk was received.
    Data {
        /// Opaque bearer link identifier.
        link_id: u32,
        /// Chunk bytes.
        data: &'a [u8],
        /// Whether this chunk ended the object.
        end: bool,
    },
    /// A client operation completed.
    Complete {
        /// Opaque bearer link identifier.
        link_id: u32,
        /// Final response code.
        response: ResponseCode,
    },
    /// The bearer was closed.
    Disconnected {
        /// Opaque bearer link identifier.
        link_id: u32,
        /// Why the session closed.
        reason: DisconnectReason,
    },
    /// The link does not satisfy the configured security policy.
    SecurityRequired {
        /// Opaque bearer link identifier.
        link_id: u32,
        /// Missing requirements.
        requirements: SecurityRequirements,
    },
    /// A recoverable or terminal protocol error.
    Error(Error),
}

/// A sans-IO OBEX/GOEP session.
///
/// `PACKET` bounds one outbound OBEX packet, `BODY` bounds one body chunk
/// retained in an event, `EVENTS` bounds the event queue, and `OUT` bounds the
/// complete packets waiting for the bearer adapter.
pub struct ObexSession<
    const PACKET: usize = 512,
    const BODY: usize = 512,
    const EVENTS: usize = 8,
    const OUT: usize = 4,
> {
    role: ObexRole,
    config: ObexConfig,
    state: ObexState,
    link_id: Option<u32>,
    session_active: bool,
    connection_id: u32,
    peer_max_packet: u16,
    bearer_max_packet: u16,
    srm: SrmState,
    server_srmp_wait: bool,
    server_continue_pending: bool,
    active: Option<ActiveOperation>,
    events: Deque<QueuedEvent<BODY>, EVENTS>,
    out: Deque<OutMessage<PACKET>, OUT>,
    current_out: Option<OutMessage<PACKET>>,
    current_event: Option<QueuedEvent<BODY>>,
    disconnect_pending: bool,
    now: Instant,
    deadline: Option<Instant>,
    events_dropped: u32,
    protocol_errors: u32,
}

impl<const PACKET: usize, const BODY: usize, const EVENTS: usize, const OUT: usize>
    ObexSession<PACKET, BODY, EVENTS, OUT>
{
    /// Creates a client or server session.
    pub fn new(role: ObexRole, config: ObexConfig) -> Result<Self, Error> {
        if config.max_packet < 3 {
            return Err(Error::InvalidParameter);
        }
        if EVENTS == 0 || OUT == 0 {
            return Err(Error::InvalidParameter);
        }
        let mut config = config;
        if PACKET < u16::MAX as usize && config.max_packet > PACKET as u16 {
            config.max_packet = PACKET as u16;
        }
        Ok(Self {
            role,
            config,
            state: ObexState::Idle,
            link_id: None,
            session_active: false,
            connection_id: 0,
            peer_max_packet: 0,
            bearer_max_packet: 0,
            srm: SrmState::Disabled,
            server_srmp_wait: false,
            server_continue_pending: false,
            active: None,
            events: Deque::new(),
            out: Deque::new(),
            current_out: None,
            current_event: None,
            disconnect_pending: false,
            now: Instant::ZERO,
            deadline: None,
            events_dropped: 0,
            protocol_errors: 0,
        })
    }

    /// Returns the session configuration.
    #[must_use]
    pub const fn config(&self) -> ObexConfig {
        self.config
    }

    /// Returns the local role.
    #[must_use]
    pub const fn role(&self) -> ObexRole {
        self.role
    }

    /// Returns the public protocol state.
    #[must_use]
    pub const fn state(&self) -> ObexState {
        self.state
    }

    /// Returns the opaque link identifier, once connected.
    #[must_use]
    pub const fn link_id(&self) -> Option<u32> {
        self.link_id
    }

    /// Returns the negotiated OBEX connection identifier.
    pub fn connection_id(&self) -> Option<u32> {
        self.session_active.then_some(self.connection_id)
    }

    /// Returns the peer's maximum OBEX packet length.
    #[must_use]
    pub const fn peer_max_packet(&self) -> u16 {
        self.peer_max_packet
    }

    /// Returns the largest OBEX packet this session will generate.
    #[must_use]
    pub fn outgoing_max_packet(&self) -> u16 {
        let mut limit = PACKET.min(u16::MAX as usize) as u16;
        if self.peer_max_packet >= 3 {
            limit = limit.min(self.peer_max_packet);
        }
        if self.bearer_max_packet != 0 {
            limit = limit.min(self.bearer_max_packet);
        }
        limit
    }

    /// Returns whether the OBEX connection is established.
    #[must_use]
    pub const fn is_connected(&self) -> bool {
        matches!(self.state, ObexState::Connected)
    }

    /// Returns whether single-response mode is active.
    #[must_use]
    pub const fn srm_active(&self) -> bool {
        matches!(self.srm, SrmState::Active)
    }

    /// Returns whether an application event is queued.
    #[must_use]
    pub fn has_event(&self) -> bool {
        !self.events.is_empty()
    }

    /// Returns the number of events dropped because the queue was full.
    #[must_use]
    pub const fn events_dropped(&self) -> u32 {
        self.events_dropped
    }

    /// Returns the number of malformed packets observed.
    #[must_use]
    pub const fn protocol_errors(&self) -> u32 {
        self.protocol_errors
    }

    /// Reports that the bearer is ready.
    ///
    /// `connection_id_hint` seeds the server's `ConnectionId`; an L2CAP adapter
    /// normally passes the channel identifier, while an RFCOMM adapter passes
    /// the DLCI or another stable link value. A client sends `CONNECT`
    /// immediately; a server waits for the peer's `CONNECT`.
    pub fn connected(&mut self, now: Instant, connection_id_hint: u32) {
        self.connected_with_link(now, connection_id_hint, connection_id_hint);
    }

    /// Reports that the bearer is ready with an explicit event link identifier.
    ///
    /// The OBEX core is bearer-neutral, so an adapter needs a way to carry its
    /// own connection handle through events without making the core know about
    /// channel identifiers. `link_id` is opaque to the core and is echoed in
    /// every [`ObexEvent`]; `connection_id_hint` still seeds the server's
    /// `ConnectionId`.
    pub fn connected_with_link(&mut self, now: Instant, link_id: u32, connection_id_hint: u32) {
        self.now = now;
        self.link_id = Some(link_id);
        self.connection_id = connection_id_hint;
        self.peer_max_packet = 0;
        self.session_active = false;
        self.active = None;
        self.srm = SrmState::Disabled;
        self.server_srmp_wait = false;
        self.server_continue_pending = false;
        self.disconnect_pending = false;
        self.out.clear();
        self.actions_clear();
        self.state = ObexState::Negotiating;
        self.deadline = Some(self.now.wrapping_add(self.config.response_timeout));
        if self.role == ObexRole::Client
            && let Err(error) = self.send_connect_request()
        {
            self.emit(QueuedEvent::Error(error));
            self.disconnect_pending = true;
            self.deadline = None;
        }
    }

    /// Reports that the bearer was closed.
    pub fn disconnected(&mut self, now: Instant, reason: DisconnectReason) {
        self.now = now;
        let link_id = self.link_id;
        let was_active = self.session_active;
        self.reset_session();
        self.link_id = link_id;
        if was_active && let Some(link_id) = link_id {
            self.emit(QueuedEvent::Disconnected { link_id, reason });
        }
    }

    /// Bounds outgoing packets by the bearer's maximum packet size.
    ///
    /// An L2CAP adapter calls this with the negotiated MTU. An RFCOMM adapter
    /// leaves it unset because the byte stream has no SDU limit.
    pub fn set_bearer_max_packet(&mut self, max_packet: u16) {
        self.bearer_max_packet = max_packet;
    }

    /// Accepts one complete OBEX packet.
    ///
    /// Malformed packets are reported through [`Error`] and never panic.
    pub fn received(&mut self, now: Instant, packet: &[u8]) -> Result<(), Error> {
        self.now = now;
        if self.link_id.is_none() {
            return Err(Error::UnexpectedState);
        }
        let message = match Message::parse(packet) {
            Ok(message) => message,
            Err(error) => {
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                self.emit(QueuedEvent::Error(error));
                return Ok(());
            }
        };
        match self.role {
            ObexRole::Client => self.on_response(message),
            ObexRole::Server => self.on_request(message),
        }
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
        self.protocol_errors = self.protocol_errors.saturating_add(1);
        self.emit(QueuedEvent::Error(Error::Timeout));

        match self.state {
            ObexState::Receiving => {
                self.active = None;
                self.srm = SrmState::Disabled;
                self.state = ObexState::Connected;
            }
            ObexState::Negotiating | ObexState::Disconnecting => {
                self.disconnect_pending = true;
                self.session_active = false;
                self.active = None;
                self.state = ObexState::Idle;
            }
            _ => {}
        }
    }

    /// Returns the next timer deadline.
    pub const fn next_deadline(&self) -> Option<Instant> {
        self.deadline
    }

    /// Returns the next complete outbound OBEX packet.
    ///
    /// The returned bytes borrow internal storage until the next poll.
    pub fn poll_packet(&mut self) -> Option<&[u8]> {
        self.current_out = None;
        let message = self.out.pop_front()?;
        self.current_out = Some(message);
        self.current_out.as_ref().map(OutMessage::as_slice)
    }

    /// Re-returns the packet most recently yielded by [`Self::poll_packet`].
    ///
    /// RFCOMM adapters use this when a bearer send returns `WouldBlock` so the
    /// same packet can be retried without being lost or duplicated.
    pub fn current_packet(&self) -> Option<&[u8]> {
        self.current_out.as_ref().map(OutMessage::as_slice)
    }

    /// Releases the packet most recently yielded by [`Self::poll_packet`].
    pub fn packet_delivered(&mut self) {
        self.current_out = None;
    }

    /// Queues a `SecurityRequired` event for an adapter.
    pub fn raise_security_required(&mut self, link_id: u32, requirements: SecurityRequirements) {
        // A shared session is driven by two transports in a dual-bearer facade.
        // Both see the same link event; queue it once per link.
        if self.events.iter().any(|event| {
            matches!(
                event,
                QueuedEvent::SecurityRequired {
                    link_id: queued,
                    ..
                } if *queued == link_id
            )
        }) {
            return;
        }
        self.emit(QueuedEvent::SecurityRequired {
            link_id,
            requirements,
        });
    }

    /// Queues an adapter-level error without changing protocol state.
    pub fn report_error(&mut self, error: Error) {
        self.emit(QueuedEvent::Error(error));
    }

    /// Returns the next application event.
    pub fn poll_event(&mut self) -> Option<ObexEvent<'_>> {
        self.current_event = None;
        let event = self.events.pop_front()?;
        self.current_event = Some(event);
        let event = self.current_event.as_ref()?;
        Some(match event {
            QueuedEvent::Connected {
                link_id,
                connection_id,
                max_packet,
            } => ObexEvent::Connected {
                link_id: *link_id,
                connection_id: *connection_id,
                max_packet: *max_packet,
            },
            QueuedEvent::Request { link_id, request } => ObexEvent::Request {
                link_id: *link_id,
                request: *request,
            },
            QueuedEvent::Response { link_id, response } => ObexEvent::Response {
                link_id: *link_id,
                response: *response,
            },
            QueuedEvent::Data { link_id, data, end } => ObexEvent::Data {
                link_id: *link_id,
                data: data.as_slice(),
                end: *end,
            },
            QueuedEvent::Complete { link_id, response } => ObexEvent::Complete {
                link_id: *link_id,
                response: *response,
            },
            QueuedEvent::Disconnected { link_id, reason } => ObexEvent::Disconnected {
                link_id: *link_id,
                reason: *reason,
            },
            QueuedEvent::SecurityRequired {
                link_id,
                requirements,
            } => ObexEvent::SecurityRequired {
                link_id: *link_id,
                requirements: *requirements,
            },
            QueuedEvent::Error(error) => ObexEvent::Error(*error),
        })
    }

    /// Returns and clears the request to close the bearer.
    ///
    /// The adapter must drain [`Self::poll_packet`] first so a final response
    /// or `DISCONNECT` reaches the peer before the bearer disappears.
    pub fn take_disconnect(&mut self) -> bool {
        if self.disconnect_pending && self.out.is_empty() && self.current_out.is_none() {
            self.disconnect_pending = false;
            true
        } else {
            false
        }
    }

    // ---- Client commands ----------------------------------------------

    /// Issues a `GET` request.
    pub fn get(
        &mut self,
        now: Instant,
        object_type: &[u8],
        image_handle: Option<&[u8]>,
        image_descriptor: Option<&[u8]>,
    ) -> Result<(), Error> {
        self.get_with(
            now,
            GetRequest {
                object_type: Some(object_type),
                image_handle,
                image_descriptor,
                ..GetRequest::default()
            },
        )
    }

    /// Issues a `GET` request with an explicit header set.
    pub fn get_with(&mut self, now: Instant, request: GetRequest<'_>) -> Result<(), Error> {
        self.now = now;
        self.require_client_connected()?;
        if self.active.is_some() {
            return Err(Error::UnexpectedState);
        }
        let active = ActiveOperation {
            kind: ClientOperation::Get,
            first_request: true,
            deadline: self.now.wrapping_add(self.config.response_timeout),
        };
        self.srm = if self.config.srm {
            SrmState::Requested
        } else {
            SrmState::Disabled
        };
        if let Err(error) = self.send_get(&request, true) {
            self.srm = SrmState::Disabled;
            return Err(error);
        }
        self.active = Some(active);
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
        self.put_with(
            now,
            PutRequest {
                name,
                object_type,
                length,
                application_parameters: None,
                body,
                end_of_body,
            },
        )
    }

    /// Issues a `PUT` request with an explicit header set.
    pub fn put_with(&mut self, now: Instant, request: PutRequest<'_>) -> Result<(), Error> {
        self.now = now;
        self.require_client_connected()?;
        let first = match self.active.as_ref().map(|active| active.kind) {
            None => true,
            Some(ClientOperation::Put) => false,
            Some(_) => return Err(Error::UnexpectedState),
        };
        let deadline = self.now.wrapping_add(self.config.response_timeout);
        self.send_put(&request, first)?;
        if first {
            self.active = Some(ActiveOperation {
                kind: ClientOperation::Put,
                first_request: true,
                deadline,
            });
            self.srm = SrmState::Disabled;
        } else if let Some(active) = self.active.as_mut() {
            active.first_request = false;
            active.deadline = deadline;
        }
        self.state = ObexState::Receiving;
        Ok(())
    }

    /// Issues an `ABORT` request.
    pub fn abort(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        self.require_client_connected()?;
        if self.active.is_some() {
            return Err(Error::UnexpectedState);
        }
        let active = ActiveOperation {
            kind: ClientOperation::Abort,
            first_request: true,
            deadline: self.now.wrapping_add(self.config.response_timeout),
        };
        self.send_abort()?;
        self.active = Some(active);
        self.state = ObexState::Receiving;
        Ok(())
    }

    /// Issues a `SETPATH` request.
    pub fn set_path(&mut self, now: Instant, flags: u8) -> Result<(), Error> {
        self.set_path_with(now, flags, None)
    }

    /// Issues a `SETPATH` request for one directory element.
    pub fn set_path_with(
        &mut self,
        now: Instant,
        flags: u8,
        name: Option<&[u8]>,
    ) -> Result<(), Error> {
        self.now = now;
        self.require_client_connected()?;
        if self.active.is_some() {
            return Err(Error::UnexpectedState);
        }
        let active = ActiveOperation {
            kind: ClientOperation::SetPath,
            first_request: true,
            deadline: self.now.wrapping_add(self.config.response_timeout),
        };
        self.send_set_path(flags, name)?;
        self.active = Some(active);
        self.state = ObexState::Receiving;
        Ok(())
    }

    /// Closes the OBEX connection.
    pub fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        if self.link_id.is_none() {
            self.state = ObexState::Idle;
            return Ok(());
        }
        match self.role {
            ObexRole::Client => {
                if !matches!(
                    self.state,
                    ObexState::Connected | ObexState::Receiving | ObexState::Negotiating
                ) {
                    return Err(Error::UnexpectedState);
                }
                self.send_disconnect()?;
                self.active = Some(ActiveOperation {
                    kind: ClientOperation::Disconnect,
                    first_request: true,
                    deadline: self.now.wrapping_add(self.config.response_timeout),
                });
                self.state = ObexState::Disconnecting;
                Ok(())
            }
            ObexRole::Server => {
                self.disconnect_pending = true;
                self.state = ObexState::Disconnecting;
                Ok(())
            }
        }
    }

    // ---- Server responses ---------------------------------------------

    /// Answers the current server request.
    pub fn respond(
        &mut self,
        now: Instant,
        code: ResponseCode,
        object_type: Option<&[u8]>,
        length: Option<u32>,
        body: &[u8],
        end_of_body: bool,
    ) -> Result<(), Error> {
        self.respond_with(
            now,
            ResponseSpec {
                code,
                object_type,
                length,
                body,
                end_of_body,
                ..ResponseSpec::new(code)
            },
        )
    }

    /// Answers the current server request with an explicit header set.
    pub fn respond_with(&mut self, now: Instant, spec: ResponseSpec<'_>) -> Result<(), Error> {
        self.now = now;
        if self.role != ObexRole::Server || !self.session_active {
            return Err(Error::UnexpectedState);
        }
        if self.server_continue_pending && !matches!(self.srm, SrmState::Active) {
            return Err(Error::UnexpectedState);
        }

        let mut buffer = [0u8; PACKET];
        let mut writer = PacketWriter::response(&mut buffer, spec.code.as_raw())?;
        writer.add_connection_id(self.connection_id)?;

        if matches!(self.srm, SrmState::Requested) {
            writer.add_srm(1)?;
            if self.server_srmp_wait {
                writer.add_srmp(1)?;
                self.srm = SrmState::Waiting;
            } else {
                self.srm = SrmState::Active;
            }
        }
        if let Some(name) = spec.name {
            writer.add_name(name)?;
        }
        if let Some(object_type) = spec.object_type {
            writer.add_type(object_type)?;
        }
        if let Some(length) = spec.length {
            writer.add_length(length)?;
        }
        if let Some(parameters) = spec.application_parameters {
            writer.add_application_parameters(parameters)?;
        }
        if !spec.body.is_empty() || spec.end_of_body {
            writer.add_body(spec.body, spec.end_of_body)?;
        }
        let packet = writer.finish()?;
        self.queue_packet(packet)?;

        self.server_continue_pending =
            spec.code == ResponseCode::Continue && !matches!(self.srm, SrmState::Active);
        if !spec.code.is_continue() {
            self.server_continue_pending = false;
            self.server_srmp_wait = false;
            self.srm = SrmState::Disabled;
        }
        Ok(())
    }

    /// Answers the current server request with an error and no object.
    pub fn respond_error(&mut self, now: Instant, code: ResponseCode) -> Result<(), Error> {
        self.respond(now, code, None, None, &[], false)
    }

    // ---- Packet handling ----------------------------------------------

    fn on_request(&mut self, message: Message<'_>) -> Result<(), Error> {
        let opcode = message.request_opcode();
        match self.state {
            ObexState::Negotiating => {
                if opcode == RequestOpcode::Connect {
                    self.handle_connect_request(message)
                } else {
                    self.protocol_errors = self.protocol_errors.saturating_add(1);
                    let _ = self.respond_error(self.now, ResponseCode::BadRequest);
                    self.disconnect_pending = true;
                    self.state = ObexState::Disconnecting;
                    Ok(())
                }
            }
            ObexState::Connected => self.handle_request(message, opcode),
            _ => Ok(()),
        }
    }

    fn handle_connect_request(&mut self, message: Message<'_>) -> Result<(), Error> {
        let Some(params) = message.connect_params() else {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            let _ = self.send_connect_response(ResponseCode::BadRequest, None, None);
            self.disconnect_pending = true;
            self.state = ObexState::Disconnecting;
            return Ok(());
        };

        let mut body: Vec<u8, BODY> = Vec::new();
        let headers = match read_headers(message, 4, &mut body) {
            Ok(headers) => headers,
            Err(error) => {
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                let _ = self.send_connect_response(ResponseCode::BadRequest, None, None);
                self.disconnect_pending = true;
                self.state = ObexState::Disconnecting;
                self.emit(QueuedEvent::Error(error));
                return Ok(());
            }
        };

        if params.version < 0x10 {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            let _ = self.send_connect_response(ResponseCode::VersionNotSupported, None, None);
            self.disconnect_pending = true;
            self.state = ObexState::Disconnecting;
            return Ok(());
        }

        if let Some(expected) = self.config.target {
            let matches = headers
                .target
                .as_ref()
                .map(|target| target.as_slice() == expected.as_slice())
                .unwrap_or(false);
            if !matches {
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                let _ = self.send_connect_response(ResponseCode::NotAcceptable, None, None);
                self.disconnect_pending = true;
                self.state = ObexState::Disconnecting;
                return Ok(());
            }
        }

        let Some(link_id) = self.link_id else {
            return Err(Error::UnexpectedState);
        };
        self.srm = SrmState::Disabled;
        self.server_srmp_wait = false;
        self.server_continue_pending = false;
        let max_packet = self.local_max_packet();
        let who = headers.target.as_ref().map(|target| target.as_slice());
        self.send_connect_response(
            ResponseCode::Success,
            Some(ConnectParams {
                version: VERSION,
                flags: 0,
                max_packet,
            }),
            who,
        )?;
        self.peer_max_packet = self.effective_packet_limit(params.max_packet);
        self.state = ObexState::Connected;
        self.session_active = true;
        self.deadline = None;
        self.emit(QueuedEvent::Connected {
            link_id,
            connection_id: self.connection_id,
            max_packet,
        });
        Ok(())
    }

    fn handle_request(&mut self, message: Message<'_>, opcode: RequestOpcode) -> Result<(), Error> {
        // The peer took its turn, so a response is owed again whatever the
        // request is: `ABORT` and `DISCONNECT` may follow a `Continue` too.
        self.server_continue_pending = false;
        let (operation, skip) = match opcode {
            RequestOpcode::Disconnect => {
                let mut body: Vec<u8, BODY> = Vec::new();
                let Ok(headers) = read_headers(message, 0, &mut body) else {
                    self.protocol_errors = self.protocol_errors.saturating_add(1);
                    let _ = self.respond_error(self.now, ResponseCode::BadRequest);
                    return Ok(());
                };
                if !self.connection_matches(&headers) {
                    let _ = self.respond_error(self.now, ResponseCode::BadRequest);
                    return Ok(());
                }
                self.respond_error(self.now, ResponseCode::Success)?;
                self.disconnect_pending = true;
                self.deadline = None;
                self.state = ObexState::Disconnecting;
                return Ok(());
            }
            RequestOpcode::Abort => (ObexOperation::Abort, 0),
            RequestOpcode::SetPath => {
                let Some(flags) = message.set_path_flags() else {
                    self.protocol_errors = self.protocol_errors.saturating_add(1);
                    let _ = self.respond_error(self.now, ResponseCode::BadRequest);
                    return Ok(());
                };
                (ObexOperation::SetPath { flags }, 2)
            }
            RequestOpcode::Get { final_packet } => (ObexOperation::Get { final_packet }, 0),
            RequestOpcode::Put { final_packet } => (ObexOperation::Put { final_packet }, 0),
            RequestOpcode::Connect => {
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                self.respond_error(self.now, ResponseCode::BadRequest)?;
                return Ok(());
            }
            RequestOpcode::Unknown(raw) => (ObexOperation::Unknown(raw), 0),
            RequestOpcode::Action { .. } => (ObexOperation::Unknown(message.code()), 0),
            RequestOpcode::Session => (ObexOperation::Unknown(message.code()), 0),
        };

        let mut body: Vec<u8, BODY> = Vec::new();
        let headers = match read_headers(message, skip, &mut body) {
            Ok(headers) => headers,
            Err(error) => {
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                let _ = self.respond_error(self.now, ResponseCode::BadRequest);
                self.emit(QueuedEvent::Error(error));
                return Ok(());
            }
        };

        if !self.connection_matches(&headers) {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            self.respond_error(self.now, ResponseCode::BadRequest)?;
            return Ok(());
        }

        if matches!(operation, ObexOperation::Unknown(_)) {
            self.respond_error(self.now, ResponseCode::NotImplemented)?;
            return Ok(());
        }

        if matches!(
            operation,
            ObexOperation::Get { .. } | ObexOperation::Put { .. }
        ) {
            self.update_server_srm(&headers);
        }

        let Some(link_id) = self.link_id else {
            return Err(Error::UnexpectedState);
        };
        self.emit(QueuedEvent::Request {
            link_id,
            request: ObexRequest { operation, headers },
        });
        if headers.has_body {
            self.emit(QueuedEvent::Data {
                link_id,
                data: body,
                end: headers.end_of_body,
            });
        }
        Ok(())
    }

    fn on_response(&mut self, message: Message<'_>) -> Result<(), Error> {
        match self.state {
            ObexState::Negotiating => self.handle_connect_response(message),
            ObexState::Receiving | ObexState::Disconnecting => self.handle_client_response(message),
            _ => Ok(()),
        }
    }

    fn handle_connect_response(&mut self, message: Message<'_>) -> Result<(), Error> {
        let code = message.response_code();
        let success = code.is_success();
        let params = message
            .connect_params()
            .filter(|params| (0x10..=0x1f).contains(&params.version));
        let skip = if params.is_some() { 4 } else { 0 };
        let mut body: Vec<u8, BODY> = Vec::new();
        let headers = match read_headers(message, skip, &mut body) {
            Ok(headers) => headers,
            Err(error) => {
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                self.emit(QueuedEvent::Error(error));
                return Err(error);
            }
        };
        let Some(link_id) = self.link_id else {
            return Err(Error::UnexpectedState);
        };
        self.emit(QueuedEvent::Response {
            link_id,
            response: ObexResponse { code, headers },
        });
        self.active = None;
        self.deadline = None;
        if success {
            self.connection_id = headers.connection_id.unwrap_or(self.connection_id);
            self.peer_max_packet = params
                .map(|params| self.effective_packet_limit(params.max_packet))
                .unwrap_or(0);
            self.state = ObexState::Connected;
            self.session_active = true;
            self.emit(QueuedEvent::Connected {
                link_id,
                connection_id: self.connection_id,
                max_packet: self.local_max_packet(),
            });
        } else {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            self.emit(QueuedEvent::Error(Error::Response(code)));
            self.disconnect_pending = true;
            self.state = ObexState::Disconnecting;
        }
        Ok(())
    }

    fn handle_client_response(&mut self, message: Message<'_>) -> Result<(), Error> {
        let code = message.response_code();
        let kind = match self.active.as_ref() {
            Some(active) => active.kind,
            None => {
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                return Ok(());
            }
        };

        let mut body: Vec<u8, BODY> = Vec::new();
        let headers = match read_headers(message, 0, &mut body) {
            Ok(headers) => headers,
            Err(error) => {
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                self.emit(QueuedEvent::Error(error));
                return Ok(());
            }
        };

        if code.is_continue() {
            let previous = self.srm;
            if headers.srm == Some(1) {
                self.srm = if headers.srmp == Some(1) {
                    SrmState::Waiting
                } else {
                    SrmState::Active
                };
            } else if matches!(self.srm, SrmState::Waiting) && headers.srmp != Some(1) {
                self.srm = SrmState::Active;
            }
            let _ = previous;
        }

        let Some(link_id) = self.link_id else {
            return Err(Error::UnexpectedState);
        };
        self.emit(QueuedEvent::Response {
            link_id,
            response: ObexResponse { code, headers },
        });
        if headers.has_body {
            self.emit(QueuedEvent::Data {
                link_id,
                data: body,
                end: headers.end_of_body,
            });
        }

        if kind == ClientOperation::Disconnect {
            self.active = None;
            self.deadline = None;
            self.disconnect_pending = true;
            self.state = ObexState::Disconnecting;
            return Ok(());
        }

        if code.is_continue() {
            if kind == ClientOperation::Get && !matches!(self.srm, SrmState::Active) {
                if let Some(active) = self.active.as_mut() {
                    active.first_request = false;
                    active.deadline = self.now.wrapping_add(self.config.response_timeout);
                }
                self.send_get_continuation()?;
            } else if let Some(active) = self.active.as_mut() {
                active.deadline = self.now.wrapping_add(self.config.response_timeout);
            }
            return Ok(());
        }

        self.active = None;
        self.deadline = None;
        self.srm = SrmState::Disabled;
        self.state = ObexState::Connected;
        self.emit(QueuedEvent::Complete {
            link_id,
            response: code,
        });
        Ok(())
    }

    // ---- Packet builders ----------------------------------------------

    fn local_max_packet(&self) -> u16 {
        let capacity = PACKET.min(u16::MAX as usize) as u16;
        let mut limit = self.config.max_packet.min(capacity);
        if self.bearer_max_packet != 0 {
            limit = limit.min(self.bearer_max_packet);
        }
        limit
    }

    fn effective_packet_limit(&self, peer_max_packet: u16) -> u16 {
        if self.bearer_max_packet == 0 {
            peer_max_packet
        } else {
            peer_max_packet.min(self.bearer_max_packet)
        }
    }

    fn send_connect_request(&mut self) -> Result<(), Error> {
        let max_packet = self.local_max_packet();
        let mut buffer = [0u8; PACKET];
        let mut writer = PacketWriter::request(&mut buffer, packet::opcode::CONNECT)?;
        writer.push(&[VERSION, 0, (max_packet >> 8) as u8, max_packet as u8])?;
        if let Some(target) = self.config.target {
            writer.add_target(&target)?;
        }
        let packet = writer.finish()?;
        self.queue_packet(packet)
    }

    fn send_connect_response(
        &mut self,
        code: ResponseCode,
        params: Option<ConnectParams>,
        who: Option<&[u8]>,
    ) -> Result<(), Error> {
        let mut buffer = [0u8; PACKET];
        let mut writer = PacketWriter::response(&mut buffer, code.as_raw())?;
        if let Some(params) = params {
            writer.push(&[
                params.version,
                params.flags,
                (params.max_packet >> 8) as u8,
                params.max_packet as u8,
            ])?;
            writer.add_connection_id(self.connection_id)?;
            if let Some(who) = who {
                writer.add_who(who)?;
            }
        }
        let packet = writer.finish()?;
        self.queue_packet(packet)
    }

    fn send_disconnect(&mut self) -> Result<(), Error> {
        let mut buffer = [0u8; PACKET];
        let mut writer = PacketWriter::request(&mut buffer, packet::opcode::DISCONNECT)?;
        writer.add_connection_id(self.connection_id)?;
        let packet = writer.finish()?;
        self.queue_packet(packet)
    }

    fn send_abort(&mut self) -> Result<(), Error> {
        let mut buffer = [0u8; PACKET];
        let mut writer = PacketWriter::request(&mut buffer, packet::opcode::ABORT)?;
        writer.add_connection_id(self.connection_id)?;
        let packet = writer.finish()?;
        self.queue_packet(packet)
    }

    fn send_set_path(&mut self, flags: u8, name: Option<&[u8]>) -> Result<(), Error> {
        let mut buffer = [0u8; PACKET];
        let mut writer = PacketWriter::request(&mut buffer, packet::opcode::SETPATH)?;
        writer.push(&[flags, 0])?;
        writer.add_connection_id(self.connection_id)?;
        if let Some(name) = name {
            writer.add_name(name)?;
        }
        let packet = writer.finish()?;
        self.queue_packet(packet)
    }

    fn send_get(&mut self, request: &GetRequest<'_>, first: bool) -> Result<(), Error> {
        let mut buffer = [0u8; PACKET];
        let mut writer = PacketWriter::request(&mut buffer, packet::opcode::GET_FINAL)?;
        writer.add_connection_id(self.connection_id)?;
        if first {
            if let Some(name) = request.name {
                writer.add_name(name)?;
            }
            if let Some(object_type) = request.object_type {
                writer.add_type(object_type)?;
            }
            if let Some(parameters) = request.application_parameters {
                writer.add_application_parameters(parameters)?;
            }
            if let Some(handle) = request.image_handle {
                writer.add_image_handle(handle)?;
            }
            if let Some(descriptor) = request.image_descriptor {
                writer.add_image_descriptor(descriptor)?;
            }
            if matches!(self.srm, SrmState::Requested) {
                writer.add_srm(1)?;
            }
        }
        let packet = writer.finish()?;
        self.queue_packet(packet)
    }

    fn send_get_continuation(&mut self) -> Result<(), Error> {
        let mut buffer = [0u8; PACKET];
        let mut writer = PacketWriter::request(&mut buffer, packet::opcode::GET_FINAL)?;
        writer.add_connection_id(self.connection_id)?;
        let packet = writer.finish()?;
        self.queue_packet(packet)
    }

    fn send_put(&mut self, request: &PutRequest<'_>, first: bool) -> Result<(), Error> {
        let opcode = if request.end_of_body {
            packet::opcode::PUT_FINAL
        } else {
            packet::opcode::PUT
        };
        let mut buffer = [0u8; PACKET];
        let mut writer = PacketWriter::request(&mut buffer, opcode)?;
        writer.add_connection_id(self.connection_id)?;
        if first {
            if let Some(name) = request.name {
                writer.add_name(name)?;
            }
            if let Some(object_type) = request.object_type {
                writer.add_type(object_type)?;
            }
            if let Some(length) = request.length {
                writer.add_length(length)?;
            }
            if let Some(parameters) = request.application_parameters {
                writer.add_application_parameters(parameters)?;
            }
        }
        writer.add_body(request.body, request.end_of_body)?;
        let packet = writer.finish()?;
        self.queue_packet(packet)
    }

    // ---- Helpers ------------------------------------------------------

    fn queue_packet(&mut self, packet: &[u8]) -> Result<(), Error> {
        if packet.len() > usize::from(self.outgoing_max_packet()) {
            return Err(Error::NoResources);
        }
        let message = OutMessage::new(packet)?;
        self.out.push_back(message).map_err(|_| Error::NoResources)
    }

    fn emit(&mut self, event: QueuedEvent<BODY>) {
        if self.events.push_back(event).is_err() {
            self.events_dropped = self.events_dropped.saturating_add(1);
        }
    }

    fn connection_matches(&self, headers: &ObexHeaders) -> bool {
        match headers.connection_id {
            Some(connection_id) => connection_id == self.connection_id,
            None => true,
        }
    }

    fn update_server_srm(&mut self, headers: &ObexHeaders) {
        if headers.srm == Some(1) && matches!(self.srm, SrmState::Disabled) {
            self.srm = SrmState::Requested;
        }
        if headers.srmp == Some(1) && matches!(self.srm, SrmState::Requested) {
            self.server_srmp_wait = true;
        }
        if matches!(self.srm, SrmState::Waiting) && headers.srmp != Some(1) {
            self.srm = SrmState::Active;
        }
    }

    fn require_client_connected(&self) -> Result<(), Error> {
        if self.role != ObexRole::Client
            || !self.session_active
            || !matches!(self.state, ObexState::Connected)
        {
            return Err(Error::UnexpectedState);
        }
        Ok(())
    }

    fn actions_clear(&mut self) {
        self.current_out = None;
    }

    fn reset_session(&mut self) {
        self.session_active = false;
        self.active = None;
        self.srm = SrmState::Disabled;
        self.server_srmp_wait = false;
        self.server_continue_pending = false;
        self.disconnect_pending = false;
        self.deadline = None;
        self.out.clear();
        self.actions_clear();
        self.state = ObexState::Idle;
    }
}

fn read_headers<const BODY: usize>(
    message: Message<'_>,
    skip: usize,
    body: &mut Vec<u8, BODY>,
) -> Result<ObexHeaders, Error> {
    let mut headers = ObexHeaders::default();
    for header in message.headers_after(skip) {
        let header = header?;
        match header.id() {
            header::id::CONNECTION_ID => headers.connection_id = header.as_u32(),
            header::id::LENGTH => headers.length = header.as_u32(),
            header::id::NAME => {
                let mut text = [0u8; MAX_NAME];
                if let Ok(len) = header.decode_ascii(&mut text) {
                    headers.name = Bytes::from_slice(&text[..len]).ok();
                }
            }
            header::id::TYPE => {
                let mut text = [0u8; MAX_OBJECT_TYPE];
                if let Ok(len) = header.decode_ascii(&mut text) {
                    headers.object_type = Bytes::from_slice(&text[..len]).ok();
                }
            }
            header::id::IMAGE_HANDLE => {
                let mut text = [0u8; MAX_IMAGE_HANDLE];
                if let Ok(len) = header.decode_ascii(&mut text) {
                    headers.image_handle = Bytes::from_slice(&text[..len]).ok();
                }
            }
            header::id::IMAGE_DESCRIPTOR => {
                headers.image_descriptor = Bytes::from_slice(header.value()).ok();
            }
            header::id::APPLICATION_PARAMETERS => {
                headers.application_parameters = Bytes::from_slice(header.value()).ok();
            }
            header::id::TARGET => {
                headers.target = Bytes::from_slice(header.value()).ok();
            }
            header::id::SRM => headers.srm = header.as_u8(),
            header::id::SRMP => headers.srmp = header.as_u8(),
            header::id::BODY => {
                headers.has_body = true;
                body.extend_from_slice(header.value())
                    .map_err(|_| Error::NoResources)?;
            }
            header::id::END_OF_BODY => {
                headers.has_body = true;
                headers.end_of_body = true;
                body.extend_from_slice(header.value())
                    .map_err(|_| Error::NoResources)?;
            }
            _ => {}
        }
    }
    Ok(headers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::header::{PacketWriter, id};
    use bt_core::ConnHandle;

    type TestSession = ObexSession<512, 512, 8, 8>;

    fn client() -> TestSession {
        TestSession::new(ObexRole::Client, ObexConfig::default()).unwrap()
    }

    fn server() -> TestSession {
        TestSession::new(ObexRole::Server, ObexConfig::default()).unwrap()
    }

    fn connected_client() -> TestSession {
        let mut session = client();
        session.connected(Instant::ZERO, 0x40);
        session.out.clear();
        session.poll_packet();
        // Complete the client handshake with a synthetic success response.
        let mut buffer = [0u8; 32];
        let mut writer = PacketWriter::response(&mut buffer, packet::response::SUCCESS).unwrap();
        writer.push(&[VERSION, 0, 0x02, 0x00]).unwrap();
        writer.add_connection_id(0x40).unwrap();
        let packet = writer.finish().unwrap();
        session.received(Instant::ZERO, packet).unwrap();
        while session.poll_event().is_some() {}
        session
    }

    fn connected_server() -> TestSession {
        let mut session = server();
        session.connected(Instant::ZERO, 0x40);
        let mut buffer = [0u8; 32];
        let mut writer = PacketWriter::request(&mut buffer, packet::opcode::CONNECT).unwrap();
        writer.push(&[VERSION, 0, 0x02, 0x00]).unwrap();
        let packet = writer.finish().unwrap();
        session.received(Instant::ZERO, packet).unwrap();
        while session.poll_event().is_some() {}
        session.out.clear();
        session.poll_packet();
        session
    }

    #[test]
    fn client_sends_connect_when_the_bearer_is_ready() {
        let mut session = client();
        session.set_bearer_max_packet(64);
        session.connected(Instant::ZERO, 7);
        let packet = session.poll_packet().unwrap();
        let message = Message::parse(packet).unwrap();
        assert_eq!(message.request_opcode(), RequestOpcode::Connect);
        assert_eq!(message.connect_params().unwrap().max_packet, 64);
    }

    /// Every request a peer may send instead of the next `GET` packet.
    #[test]
    fn server_answers_abort_and_disconnect_after_a_continue() {
        for opcode in [packet::opcode::ABORT, packet::opcode::DISCONNECT] {
            let mut session = connected_server();
            let mut buffer = [0u8; 64];
            let mut writer = PacketWriter::request(&mut buffer, packet::opcode::GET_FINAL).unwrap();
            writer.add_type(b"x-bt/phonebook").unwrap();
            let get = writer.finish().unwrap();
            session.received(Instant::ZERO, get).unwrap();
            session
                .respond(
                    Instant::ZERO,
                    ResponseCode::Continue,
                    None,
                    None,
                    b"part",
                    false,
                )
                .unwrap();
            session.poll_packet().unwrap();
            while session.poll_event().is_some() {}

            let mut buffer = [0u8; 8];
            let request = PacketWriter::request(&mut buffer, opcode)
                .unwrap()
                .finish()
                .unwrap()
                .to_vec();
            session.received(Instant::ZERO, &request).unwrap();
            if opcode == packet::opcode::ABORT {
                assert!(matches!(
                    session.poll_event(),
                    Some(ObexEvent::Request {
                        request: ObexRequest {
                            operation: ObexOperation::Abort,
                            ..
                        },
                        ..
                    })
                ));
                session
                    .respond_error(Instant::ZERO, ResponseCode::Success)
                    .unwrap();
            }
            let answer = Message::parse(session.poll_packet().unwrap()).unwrap();
            assert!(answer.response_code().is_success(), "opcode {opcode:#04x}");
            session.poll_packet();
            assert_eq!(
                session.take_disconnect(),
                opcode == packet::opcode::DISCONNECT
            );
        }
    }

    #[test]
    fn server_echoes_the_target_in_who() {
        let mut session = server();
        session.connected(Instant::ZERO, 0x40);
        let target = crate::bip::COVER_ART_TARGET;
        let mut buffer = [0u8; 64];
        let mut writer = PacketWriter::request(&mut buffer, packet::opcode::CONNECT).unwrap();
        writer.push(&[VERSION, 0, 0x02, 0x00]).unwrap();
        writer.add_target(&target).unwrap();
        let packet = writer.finish().unwrap();
        session.received(Instant::ZERO, packet).unwrap();
        let response = session.poll_packet().unwrap();
        let message = Message::parse(response).unwrap();
        assert!(
            message
                .headers_after(4)
                .any(|header| header.unwrap().id() == id::WHO)
        );
    }

    #[test]
    fn rejects_malformed_packets_without_panicking() {
        let mut session = server();
        session.connected(Instant::ZERO, 1);
        session.received(Instant::ZERO, &[0x80, 0xff]).unwrap();
        assert_eq!(session.protocol_errors(), 1);
        assert!(matches!(
            session.poll_event(),
            Some(ObexEvent::Error(Error::Malformed))
        ));
    }

    #[test]
    fn client_get_with_application_parameters() {
        let mut session = connected_client();
        session
            .get_with(
                Instant::ZERO,
                GetRequest {
                    name: Some(b"/telecom/pb.vcf"),
                    object_type: Some(b"x-bt/phonebook"),
                    application_parameters: Some(&[0x01, 0x01, 0x00]),
                    ..GetRequest::default()
                },
            )
            .unwrap();
        let packet = session.poll_packet().unwrap();
        let message = Message::parse(packet).unwrap();
        assert_eq!(
            message.request_opcode(),
            RequestOpcode::Get { final_packet: true }
        );
        assert!(
            message
                .headers()
                .any(|h| h.unwrap().id() == id::APPLICATION_PARAMETERS)
        );
    }

    #[test]
    fn server_exposes_requests_and_body_chunks() {
        let mut session = connected_server();
        let mut buffer = [0u8; 64];
        let mut writer = PacketWriter::request(&mut buffer, packet::opcode::PUT_FINAL).unwrap();
        writer.add_connection_id(0x40).unwrap();
        writer.add_body(b"hello", true).unwrap();
        let packet = writer.finish().unwrap();
        session.received(Instant::ZERO, packet).unwrap();
        assert!(matches!(
            session.poll_event(),
            Some(ObexEvent::Request {
                request: ObexRequest {
                    operation: ObexOperation::Put { final_packet: true },
                    ..
                },
                ..
            })
        ));
        assert!(matches!(
            session.poll_event(),
            Some(ObexEvent::Data {
                data: b"hello",
                end: true,
                ..
            })
        ));
    }

    #[test]
    fn outgoing_packets_are_bounded_by_the_bearer() {
        let mut session = connected_server();
        session.set_bearer_max_packet(64);
        session.peer_max_packet = 64;
        assert_eq!(session.outgoing_max_packet(), 64);
        assert_eq!(
            session.respond(
                Instant::ZERO,
                ResponseCode::Continue,
                None,
                None,
                &[0u8; 120],
                false,
            ),
            Err(Error::NoResources)
        );
    }

    #[test]
    fn timeout_is_wrap_safe() {
        let mut session = TestSession::new(
            ObexRole::Client,
            ObexConfig {
                response_timeout: bt_core::Duration::from_micros(10),
                ..ObexConfig::default()
            },
        )
        .unwrap();
        session.connected(Instant::from_micros(u64::MAX - 5), 1);
        session.poll_packet();
        session.packet_delivered();
        session.handle_timeout(Instant::from_micros(10));
        assert!(session.take_disconnect());
    }

    #[test]
    fn core_does_not_need_conn_handles() {
        // The pure core accepts an opaque link id, so a bearer-neutral test can
        // exercise it without constructing any transport type.
        let mut session = server();
        session.connected(Instant::ZERO, 99);
        assert_eq!(session.link_id(), Some(99));
        let _ = ConnHandle::new(1).unwrap();
    }
}
