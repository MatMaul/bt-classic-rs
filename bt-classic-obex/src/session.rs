//! The sans-IO OBEX/GOEP session.
//!
//! One [`ObexSession`] owns one OBEX connection over one L2CAP channel. A
//! client discovers the peer's BIP service over SDP (or connects to a known
//! PSM), performs `CONNECT`, and issues `GET`/`PUT`/`ABORT`/`SETPATH`
//! operations. A server accepts inbound channels, answers `CONNECT`, and
//! exposes requests to the application. Large objects are streamed as bounded
//! `Body`/`EndOfBody` chunks; the session never buffers a whole object.

use bt_classic_core::{debug, info, warn};

use bt_classic_core::collections::{Deque, Vec};

use bt_classic_core::{
    BdAddr, ChannelDirection, ChannelId, ConnHandle, ConnectionResult, Error as CoreError, Event,
    Instant, L2capAction, L2capChannelParams, L2capEvent, LinkEvent, SdpEvent,
    SecurityRequirements, SecurityState, Status, sdp::SDP_PSM,
};

use crate::error::Error;
use crate::header::{self, Bytes, PacketWriter};
use crate::packet::{self, ConnectParams, Message, RequestOpcode, ResponseCode, VERSION};
use crate::profile::{
    GetRequest, MAX_IMAGE_HANDLE, MAX_NAME, MAX_OBJECT_TYPE, ObexConfig, ObexEvent, ObexHeaders,
    ObexOperation, ObexRequest, ObexResponse, ObexRole, ObexState, ResponseSpec,
};
use crate::sdp::{self as bip_sdp, Discovery, SdpAction, discovery};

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

#[derive(Clone, Copy, Debug)]
enum QueuedAction {
    SdpConnect(ConnHandle),
    SdpSearch(ConnHandle),
    SdpContinue(ConnHandle),
    SdpDisconnect(ConnHandle),
    L2capConnect {
        handle: ConnHandle,
        psm: u16,
        params: L2capChannelParams,
    },
    L2capAccept {
        cid: ChannelId,
        params: L2capChannelParams,
    },
    L2capReject {
        cid: ChannelId,
        result: ConnectionResult,
    },
    L2capDisconnect(ChannelId),
}

struct OutMessage<const N: usize> {
    cid: ChannelId,
    len: u16,
    data: [u8; N],
}

impl<const N: usize> OutMessage<N> {
    fn new(cid: ChannelId, data: &[u8]) -> Result<Self, Error> {
        if data.len() > N || data.len() > u16::MAX as usize {
            return Err(Error::NoResources);
        }
        let mut message = Self {
            cid,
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
        data: Vec<u8, BODY>,
        end: bool,
    },
    Complete {
        handle: ConnHandle,
        response: ResponseCode,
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

/// A sans-IO OBEX/GOEP session.
///
/// `PACKET` bounds one outbound OBEX packet, `BODY` bounds one body chunk
/// retained in an event, and `ACTIONS`, `EVENTS`, and `OUT` bound the queued
/// actions, events, and outgoing packets.
pub struct ObexSession<
    const PACKET: usize = 512,
    const BODY: usize = 512,
    const ACTIONS: usize = 8,
    const EVENTS: usize = 8,
    const OUT: usize = 2,
> {
    role: ObexRole,
    config: ObexConfig,
    state: ObexState,
    handle: Option<ConnHandle>,
    addr: Option<BdAddr>,
    cid: Option<ChannelId>,
    mtu: u16,
    security: SecurityState,
    awaiting_security: bool,
    connect_requested: bool,
    connect_psm: Option<u16>,
    listening: bool,
    session_active: bool,
    connection_id: u32,
    peer_max_packet: u16,
    srm: SrmState,
    server_srmp_wait: bool,
    server_continue_pending: bool,
    active: Option<ActiveOperation>,
    discovery: Discovery,
    actions: Deque<QueuedAction, ACTIONS>,
    events: Deque<QueuedEvent<BODY>, EVENTS>,
    out: Deque<OutMessage<PACKET>, OUT>,
    current_out: Option<OutMessage<PACKET>>,
    current_event: Option<QueuedEvent<BODY>>,
    disconnect_after_output: bool,
    now: Instant,
    deadline: Option<Instant>,
    events_dropped: u32,
    protocol_errors: u32,
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> bt_classic_core::ActionSource for ObexSession<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    type Action<'a>
        = L2capAction<'a>
    where
        Self: 'a;

    fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        ObexSession::poll_action(self)
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> ObexSession<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    /// Creates a client or server session.
    pub fn new(role: ObexRole, config: ObexConfig) -> Result<Self, Error> {
        if config.max_packet < 3 {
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
            handle: None,
            addr: None,
            cid: None,
            mtu: 0,
            security: SecurityState::NONE,
            awaiting_security: false,
            connect_requested: false,
            connect_psm: None,
            listening: false,
            session_active: false,
            connection_id: 0,
            peer_max_packet: 0,
            srm: SrmState::Disabled,
            server_srmp_wait: false,
            server_continue_pending: false,
            active: None,
            discovery: discovery(),
            actions: Deque::new(),
            events: Deque::new(),
            out: Deque::new(),
            current_out: None,
            current_event: None,
            disconnect_after_output: false,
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

    /// Registers the OBEX PSM with the session's channel policy.
    pub fn register_psms(
        &self,
        stack: &mut impl bt_classic_core::StackOps,
    ) -> Result<(), CoreError> {
        stack.register_psm(crate::PSM, self.config.psm_policy())
    }

    /// Returns the local role.
    #[must_use]
    pub const fn role(&self) -> ObexRole {
        self.role
    }

    /// Returns the public session state.
    #[must_use]
    pub const fn state(&self) -> ObexState {
        self.state
    }

    /// Returns the ACL connection handle.
    pub const fn handle(&self) -> Option<ConnHandle> {
        self.handle
    }

    /// Returns the peer address reported with the ACL link.
    pub const fn addr(&self) -> Option<BdAddr> {
        self.addr
    }

    /// Returns the local L2CAP channel used by the OBEX connection.
    pub const fn channel(&self) -> Option<ChannelId> {
        self.cid
    }

    /// Returns the negotiated OBEX connection identifier.
    pub fn connection_id(&self) -> Option<u32> {
        self.session_active.then_some(self.connection_id)
    }

    /// Returns the peer's maximum OBEX packet length.
    ///
    /// A peer can advertise more than its L2CAP receive MTU (Android and iOS
    /// are known to do this), so this value is clamped to the negotiated MTU
    /// when the connection is established.
    #[must_use]
    pub const fn peer_max_packet(&self) -> u16 {
        self.peer_max_packet
    }

    /// Returns the negotiated L2CAP MTU.
    #[must_use]
    pub const fn mtu(&self) -> u16 {
        self.mtu
    }

    /// Returns the largest OBEX packet this session will generate.
    ///
    /// This is the smallest of the outbound packet buffer, the peer's OBEX
    /// MOPL, and the peer's L2CAP receive MTU. The MTU is enforced separately
    /// because a peer may advertise an MOPL that its L2CAP channel cannot
    /// carry.
    #[must_use]
    pub fn outgoing_max_packet(&self) -> u16 {
        let mut limit = PACKET.min(u16::MAX as usize) as u16;
        if self.peer_max_packet >= 3 {
            limit = limit.min(self.peer_max_packet);
        }
        if self.mtu != 0 {
            limit = limit.min(self.mtu);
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

    // ---- Client commands ----------------------------------------------

    /// Starts a client session by discovering the peer's BIP service over SDP.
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
        self.connect_psm = None;
        if !self.security_satisfied() {
            self.require_security();
            return Ok(());
        }
        self.begin_discovery(handle)
    }

    /// Starts a client session against a known OBEX PSM.
    ///
    /// AVRCP 1.6 targets advertise their cover-art PSM in the AVRCP SDP record,
    /// so an application that already knows it can skip BIP discovery.
    pub fn connect_direct(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        psm: u16,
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
        self.connect_psm = Some(psm);
        debug!("obex", "direct psm connect", u16("psm", psm));
        if !self.security_satisfied() {
            self.require_security();
            return Ok(());
        }
        self.begin_connect(handle, psm)
    }

    /// Makes a server session ready to accept inbound OBEX channels.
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
        if self.handle.is_some() {
            if !self.security_satisfied() {
                self.require_security();
                return Ok(());
            }
            self.state = ObexState::Listening;
        } else {
            self.state = ObexState::WaitingForLink;
        }
        Ok(())
    }

    /// Closes the OBEX connection.
    pub fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        let Some(cid) = self.cid else {
            self.state = if self.role == ObexRole::Server && self.listening {
                ObexState::Listening
            } else {
                ObexState::Idle
            };
            return Ok(());
        };
        info!("obex", "disconnect started", |line| {
            line.text(match self.role {
                ObexRole::Client => "client",
                ObexRole::Server => "server",
            });
        });
        match self.role {
            ObexRole::Client => {
                if !matches!(
                    self.state,
                    ObexState::Connected | ObexState::Receiving | ObexState::Negotiating
                ) {
                    return Err(Error::UnexpectedState);
                }
                let active = ActiveOperation {
                    kind: ClientOperation::Disconnect,
                    first_request: true,
                    deadline: self.now.wrapping_add(self.config.response_timeout),
                };
                self.send_disconnect()?;
                self.active = Some(active);
                self.state = ObexState::Disconnecting;
                Ok(())
            }
            ObexRole::Server => {
                self.push_action(QueuedAction::L2capDisconnect(cid))?;
                self.state = ObexState::Disconnecting;
                Ok(())
            }
        }
    }

    /// Issues a `GET` request.
    ///
    /// `object_type` is the OBEX `Type` value (for example
    /// `x-bt/img-img`). `image_handle` is encoded as a BIP `ImageHandle`
    /// UTF-16BE header and `image_descriptor` as a BIP `ImageDescriptor`.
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
    ///
    /// Profiles such as PBAP put the object path in `Name` and their
    /// parameters in `ApplicationParameters`; BIP callers can keep using
    /// [`Self::get`].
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
        info!(
            "obex",
            "transfer started",
            text("get"),
            bool("image_handle", request.image_handle.is_some())
        );
        Ok(())
    }

    /// Issues a `PUT` request.
    ///
    /// Pass `end_of_body = false` for a non-final chunk and call `put` again
    /// after the peer answers `Continue`.
    pub fn put(
        &mut self,
        now: Instant,
        name: Option<&[u8]>,
        object_type: Option<&[u8]>,
        length: Option<u32>,
        body: &[u8],
        end_of_body: bool,
    ) -> Result<(), Error> {
        self.now = now;
        self.require_client_connected()?;
        let first = match self.active.as_ref().map(|active| active.kind) {
            None => true,
            Some(ClientOperation::Put) => false,
            Some(_) => return Err(Error::UnexpectedState),
        };
        let deadline = self.now.wrapping_add(self.config.response_timeout);
        self.send_put(name, object_type, length, body, end_of_body, first)?;
        if first {
            self.active = Some(ActiveOperation {
                kind: ClientOperation::Put,
                first_request: true,
                deadline,
            });
            self.srm = SrmState::Disabled;
            info!(
                "obex",
                "transfer started",
                text("put"),
                bool("end_of_body", end_of_body)
            );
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
    ///
    /// PBAP folder navigation sends an empty `Name` to return to the root and
    /// then one `SETPATH` per path element.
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

    // ---- Server responses ---------------------------------------------

    /// Answers the current server request.
    ///
    /// `object_type` is sent as the `Type` header, `length` as `Length`, and
    /// `body` as `Body` (or `EndOfBody` when `end_of_body` is set). Pass an
    /// empty body and `end_of_body = false` for responses without an object.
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
    ///
    /// PBAP responses carry `Name`, `Type`, `ApplicationParameters`, and a
    /// `Length`; BIP callers can keep using [`Self::respond`].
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

    // ---- Core input ---------------------------------------------------

    /// Handles a normalised core event.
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
        let Some(sdp) = event.sdp() else {
            return Ok(());
        };
        match sdp {
            SdpEvent::ServiceRecord { attributes, .. } => {
                self.discovery.on_record(
                    bip_sdp::parse_record(attributes)
                        .map(|info| info.usable_for_client().then_some(info))
                        .map_err(|_| bip_sdp::DiscoveryError::NotFound),
                );
                Ok(())
            }
            SdpEvent::More { handle } => {
                self.discovery.on_more(handle);
                self.drain_sdp()
            }
            SdpEvent::Complete { handle, .. } => {
                // Another profile may run its own SDP discovery on the same
                // link, so only the transaction this session started is ours.
                if !self.discovery.is_active() {
                    return Ok(());
                }
                let result = self.discovery.on_complete(handle).map_err(Error::from);
                self.drain_sdp()?;
                match result {
                    Ok(info) => {
                        let psm = info.psm.unwrap_or(bip_sdp::PSM);
                        debug!("obex", "sdp result", |line| {
                            line.text(if info.psm.is_some() {
                                "record psm"
                            } else {
                                "well-known psm"
                            });
                        });
                        self.begin_connect(handle, psm)
                    }
                    Err(error) => {
                        warn!("obex", "sdp discovery failed");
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
        warn!("obex", "operation timeout", text(state_name(self.state)));
        self.protocol_errors = self.protocol_errors.saturating_add(1);
        self.emit(QueuedEvent::Error(Error::Timeout));

        match self.state {
            ObexState::Discovering => {
                if let Some(handle) = self.handle {
                    self.discovery.abort(handle);
                    let _ = self.drain_sdp();
                } else {
                    self.discovery.reset();
                }
                self.state = ObexState::Idle;
            }
            ObexState::Receiving => {
                self.active = None;
                self.srm = SrmState::Disabled;
                self.state = ObexState::Connected;
            }
            ObexState::Connecting | ObexState::Negotiating | ObexState::Disconnecting => {
                if let Some(cid) = self.cid {
                    let _ = self.push_action(QueuedAction::L2capDisconnect(cid));
                }
                self.session_active = false;
                self.active = None;
                self.state = if self.role == ObexRole::Server && self.listening {
                    ObexState::Listening
                } else {
                    ObexState::Idle
                };
            }
            _ => {}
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

        if let Some(action) = self.actions.pop_front() {
            return Some(match action {
                QueuedAction::SdpConnect(handle) => L2capAction::SdpConnect { handle },
                QueuedAction::SdpSearch(handle) => L2capAction::SdpSearch {
                    handle,
                    pattern: self.discovery.pattern(),
                    attributes: self.discovery.attributes(),
                    max_bytes: self.config.sdp_max_bytes,
                },
                QueuedAction::SdpContinue(handle) => L2capAction::SdpContinue { handle },
                QueuedAction::SdpDisconnect(handle) => L2capAction::SdpDisconnect { handle },
                QueuedAction::L2capConnect {
                    handle,
                    psm,
                    params,
                } => L2capAction::Connect {
                    handle,
                    psm,
                    params,
                },
                QueuedAction::L2capAccept { cid, params } => L2capAction::Accept { cid, params },
                QueuedAction::L2capReject { cid, result } => L2capAction::Reject { cid, result },
                QueuedAction::L2capDisconnect(cid) => L2capAction::Disconnect { cid },
            });
        }

        if let Some(message) = self.out.pop_front() {
            self.current_out = Some(message);
            let message = self.current_out.as_ref()?;
            return Some(L2capAction::Send {
                cid: message.cid,
                data: message.as_slice(),
            });
        }

        if self.disconnect_after_output {
            self.disconnect_after_output = false;
            if let Some(cid) = self.cid {
                return Some(L2capAction::Disconnect { cid });
            }
        }

        None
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

    // ---- Link handling ------------------------------------------------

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

    fn on_disconnected(&mut self, handle: ConnHandle, reason: Status) -> Result<(), Error> {
        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        let acl = self.handle.unwrap_or(handle);
        let active = self.session_active;
        self.reset_link();
        if active {
            self.emit(QueuedEvent::Disconnected {
                handle: acl,
                reason,
            });
        }
        Ok(())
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
        if self.role == ObexRole::Client && self.connect_requested {
            self.connect_requested = false;
            if let Some(psm) = self.connect_psm {
                self.begin_connect(handle, psm)
            } else {
                self.begin_discovery(handle)
            }
        } else if self.role == ObexRole::Server && self.listening {
            self.state = ObexState::Listening;
            Ok(())
        } else {
            Ok(())
        }
    }

    fn on_channel_request(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
    ) -> Result<(), Error> {
        if psm != bip_sdp::PSM {
            // Another profile owns this PSM; its facade decides.
            return Ok(());
        }
        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        self.handle = Some(handle);
        if self.role != ObexRole::Server || !self.listening {
            return self.push_action(QueuedAction::L2capReject {
                cid,
                result: ConnectionResult::NoResourcesAvailable,
            });
        }
        if self.cid.is_some() {
            return self.push_action(QueuedAction::L2capReject {
                cid,
                result: ConnectionResult::NoResourcesAvailable,
            });
        }
        if !self.security_satisfied() {
            warn!("obex", "channel rejected", text("security"));
            self.require_security();
            return self.push_action(QueuedAction::L2capReject {
                cid,
                result: ConnectionResult::SecurityBlock,
            });
        }
        self.state = ObexState::Connecting;
        self.push_action(QueuedAction::L2capAccept {
            cid,
            params: self.config.params,
        })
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
            if self.role != ObexRole::Client {
                return Ok(());
            }
            if direction != ChannelDirection::Outbound {
                return Ok(());
            }
            self.discovery
                .on_channel_opened(handle, cid, psm, direction);
            self.drain_sdp()?;
            return Ok(());
        }

        let expected = self.connect_psm.unwrap_or(bip_sdp::PSM);
        if psm != expected {
            return Ok(());
        }
        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        if self.cid.is_some() {
            return Ok(());
        }
        self.handle = Some(handle);
        self.cid = Some(cid);
        self.mtu = mtu.min(PACKET.min(u16::MAX as usize) as u16);
        self.session_active = true;
        self.state = ObexState::Negotiating;
        self.srm = SrmState::Disabled;
        self.server_srmp_wait = false;
        self.server_continue_pending = false;
        self.disconnect_after_output = false;
        self.deadline = Some(self.now.wrapping_add(self.config.response_timeout));

        if self.role == ObexRole::Client {
            self.send_connect_request()?;
        } else if direction != ChannelDirection::Inbound {
            // A server only accepts channels it previously accepted.
            return Ok(());
        }
        Ok(())
    }

    fn on_channel_closed(&mut self, cid: ChannelId, reason: Status) -> Result<(), Error> {
        if let Err(error) = self.discovery.on_channel_closed(cid).map_err(Error::from) {
            self.emit(QueuedEvent::Error(error));
            if self.role == ObexRole::Client && matches!(self.state, ObexState::Discovering) {
                self.state = ObexState::Idle;
                self.deadline = None;
            }
        }
        if self.cid != Some(cid) {
            return Ok(());
        }
        let was_active = self.session_active;
        let handle = self.handle;
        self.cid = None;
        self.mtu = 0;
        self.session_active = false;
        self.active = None;
        self.srm = SrmState::Disabled;
        self.server_srmp_wait = false;
        self.server_continue_pending = false;
        self.disconnect_after_output = false;
        self.deadline = None;
        self.out.clear();
        self.actions.clear();
        self.current_out = None;
        self.state = if self.role == ObexRole::Server && self.listening {
            ObexState::Listening
        } else {
            ObexState::Idle
        };
        if was_active && let Some(handle) = handle {
            self.emit(QueuedEvent::Disconnected { handle, reason });
        }
        Ok(())
    }

    // ---- SDP ----------------------------------------------------------

    fn begin_discovery(&mut self, handle: ConnHandle) -> Result<(), Error> {
        self.discovery
            .start_with(handle, self.config.discovery_uuid)?;
        self.state = ObexState::Discovering;
        self.deadline = Some(self.now.wrapping_add(self.config.response_timeout));
        self.drain_sdp()
    }

    fn begin_connect(&mut self, handle: ConnHandle, psm: u16) -> Result<(), Error> {
        self.connect_psm = Some(psm);
        self.state = ObexState::Connecting;
        self.deadline = Some(self.now.wrapping_add(self.config.response_timeout));
        self.push_action(QueuedAction::L2capConnect {
            handle,
            psm,
            params: self.config.params,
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

    // ---- Packet handling ----------------------------------------------

    fn on_data(&mut self, cid: ChannelId, data: &[u8]) -> Result<(), Error> {
        if self.cid != Some(cid) {
            return Ok(());
        }
        let message = match Message::parse(data) {
            Ok(message) => message,
            Err(error) => {
                warn!("obex", "malformed packet", dec("len", data.len() as u32));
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

    fn on_request(&mut self, message: Message<'_>) -> Result<(), Error> {
        let opcode = message.request_opcode();
        match self.state {
            ObexState::Negotiating => {
                if opcode == RequestOpcode::Connect {
                    self.handle_connect_request(message)
                } else {
                    self.protocol_errors = self.protocol_errors.saturating_add(1);
                    let _ = self.respond_error(self.now, ResponseCode::BadRequest);
                    self.disconnect_after_output = true;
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
            self.disconnect_after_output = true;
            self.state = ObexState::Disconnecting;
            return Ok(());
        };

        let mut body: Vec<u8, BODY> = Vec::new();
        let headers = match read_headers(message, 4, &mut body) {
            Ok(headers) => headers,
            Err(error) => {
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                let _ = self.send_connect_response(ResponseCode::BadRequest, None, None);
                self.disconnect_after_output = true;
                self.state = ObexState::Disconnecting;
                self.emit(QueuedEvent::Error(error));
                return Ok(());
            }
        };

        if params.version < 0x10 {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            let _ = self.send_connect_response(ResponseCode::VersionNotSupported, None, None);
            self.disconnect_after_output = true;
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
                self.disconnect_after_output = true;
                self.state = ObexState::Disconnecting;
                return Ok(());
            }
        }

        let Some(cid) = self.cid else {
            return Err(Error::UnexpectedState);
        };
        self.connection_id = u32::from(cid.raw());
        self.srm = SrmState::Disabled;
        self.server_srmp_wait = false;
        self.server_continue_pending = false;
        let max_packet = self.local_max_packet();
        // GOEP requires the server to confirm the service named by the
        // request's Target header with a matching Who header. Zephyr's cover
        // art client sends Target and rejects a response without Who.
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
        info!(
            "obex",
            "session connected",
            dec("connection_id", self.connection_id),
            u16("max_packet", max_packet)
        );
        if let Some(handle) = self.handle {
            self.emit(QueuedEvent::Connected {
                handle,
                connection_id: self.connection_id,
                max_packet,
            });
        }
        Ok(())
    }

    fn handle_request(&mut self, message: Message<'_>, opcode: RequestOpcode) -> Result<(), Error> {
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
                self.disconnect_after_output = true;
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
                // A second CONNECT is invalid on an established connection.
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
            warn!("obex", "connection id mismatch", text("request"));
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
            self.server_continue_pending = false;
        }

        let Some(handle) = self.handle else {
            return Err(Error::UnexpectedState);
        };
        debug!(
            "obex",
            "request routed",
            bool("body", headers.has_body),
            bool("image_handle", headers.image_handle.is_some())
        );
        self.emit(QueuedEvent::Request {
            handle,
            request: ObexRequest { operation, headers },
        });
        if headers.has_body {
            self.emit(QueuedEvent::Data {
                handle,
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
        // Some peers include the four CONNECT parameters on error responses.
        // Only treat the prefix as parameters when the version is plausible, so
        // a header-only error response is not misparsed.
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
        if let Some(handle) = self.handle {
            self.emit(QueuedEvent::Response {
                handle,
                response: ObexResponse { code, headers },
            });
        }
        self.active = None;
        self.deadline = None;
        if success {
            let Some(cid) = self.cid else {
                return Err(Error::UnexpectedState);
            };
            self.connection_id = headers
                .connection_id
                .unwrap_or_else(|| u32::from(cid.raw()));
            self.peer_max_packet = params
                .map(|params| self.effective_packet_limit(params.max_packet))
                .unwrap_or(0);
            self.state = ObexState::Connected;
            self.session_active = true;
            info!(
                "obex",
                "session connected",
                dec("connection_id", self.connection_id),
                u16("max_packet", self.peer_max_packet)
            );
            if let Some(handle) = self.handle {
                self.emit(QueuedEvent::Connected {
                    handle,
                    connection_id: self.connection_id,
                    max_packet: self.local_max_packet(),
                });
            }
        } else {
            warn!(
                "obex",
                "connect rejected by peer",
                dec("code", u32::from(code.as_raw()))
            );
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            self.emit(QueuedEvent::Error(Error::Response(code)));
            if let Some(cid) = self.cid {
                self.push_action(QueuedAction::L2capDisconnect(cid))?;
            }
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
                warn!("obex", "malformed response");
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
            if self.srm != previous {
                debug!("obex", "srm negotiated", |line| {
                    line.text(match self.srm {
                        SrmState::Waiting => "srmp wait",
                        SrmState::Active => "active",
                        _ => "disabled",
                    });
                });
            }
        }

        if let Some(handle) = self.handle {
            self.emit(QueuedEvent::Response {
                handle,
                response: ObexResponse { code, headers },
            });
            if headers.has_body {
                self.emit(QueuedEvent::Data {
                    handle,
                    data: body,
                    end: headers.end_of_body,
                });
            }
        }

        if kind == ClientOperation::Disconnect {
            self.active = None;
            self.deadline = None;
            if let Some(cid) = self.cid {
                self.push_action(QueuedAction::L2capDisconnect(cid))?;
            }
            self.state = ObexState::Disconnecting;
            return Ok(());
        }

        if code.is_continue() {
            if kind == ClientOperation::Get && !matches!(self.srm, SrmState::Active) {
                if let Some(active) = self.active.as_mut() {
                    active.first_request = false;
                    active.deadline = self.now.wrapping_add(self.config.response_timeout);
                }
                debug!("obex", "continuation requested", text("without srm"));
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
        info!(
            "obex",
            "transfer finished",
            dec("code", u32::from(code.as_raw()))
        );
        if let Some(handle) = self.handle {
            self.emit(QueuedEvent::Complete {
                handle,
                response: code,
            });
        }
        Ok(())
    }

    // ---- Packet builders ----------------------------------------------

    fn local_max_packet(&self) -> u16 {
        let mtu = if self.mtu == 0 {
            self.config.max_packet
        } else {
            self.mtu
        };
        let capacity = PACKET.min(u16::MAX as usize) as u16;
        self.config.max_packet.min(mtu).min(capacity)
    }

    /// Bounds a peer's advertised MOPL by the negotiated L2CAP MTU.
    ///
    /// Mainstream mobile OBEX stacks advertise a much larger MOPL than their
    /// L2CAP receive buffer. The OBEX layer must not accept a packet that
    /// `Stack::l2cap_send` will later reject.
    fn effective_packet_limit(&self, peer_max_packet: u16) -> u16 {
        if self.mtu == 0 {
            peer_max_packet
        } else {
            peer_max_packet.min(self.mtu)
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

    fn send_put(
        &mut self,
        name: Option<&[u8]>,
        object_type: Option<&[u8]>,
        length: Option<u32>,
        body: &[u8],
        end_of_body: bool,
        first: bool,
    ) -> Result<(), Error> {
        let opcode = if end_of_body {
            packet::opcode::PUT_FINAL
        } else {
            packet::opcode::PUT
        };
        let mut buffer = [0u8; PACKET];
        let mut writer = PacketWriter::request(&mut buffer, opcode)?;
        writer.add_connection_id(self.connection_id)?;
        if first {
            if let Some(name) = name {
                writer.add_name(name)?;
            }
            if let Some(object_type) = object_type {
                writer.add_type(object_type)?;
            }
            if let Some(length) = length {
                writer.add_length(length)?;
            }
        }
        writer.add_body(body, end_of_body)?;
        let packet = writer.finish()?;
        self.queue_packet(packet)
    }

    // ---- Helpers ------------------------------------------------------

    fn queue_packet(&mut self, packet: &[u8]) -> Result<(), Error> {
        let cid = self.cid.ok_or(Error::UnexpectedState)?;
        if packet.len() > usize::from(self.outgoing_max_packet()) {
            warn!(
                "obex",
                "packet exceeds peer limit",
                dec("len", packet.len() as u32),
                u16("limit", self.outgoing_max_packet())
            );
            return Err(Error::NoResources);
        }
        let message = OutMessage::new(cid, packet)?;
        self.out.push_back(message).map_err(|_| Error::NoResources)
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

    fn security_satisfied(&self) -> bool {
        match self.config.security {
            Some(requirements) => requirements.is_satisfied_by(self.security),
            None => true,
        }
    }

    fn require_security(&mut self) {
        debug!("obex", "waiting for security", |line| {
            line.text(match self.role {
                ObexRole::Client => "client",
                ObexRole::Server => "server",
            });
        });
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

    fn reset_link(&mut self) {
        self.discovery.reset();
        self.handle = None;
        self.addr = None;
        self.cid = None;
        self.mtu = 0;
        self.security = SecurityState::NONE;
        self.awaiting_security = false;
        self.connect_requested = false;
        self.connect_psm = None;
        self.session_active = false;
        self.active = None;
        self.srm = SrmState::Disabled;
        self.server_srmp_wait = false;
        self.server_continue_pending = false;
        self.disconnect_after_output = false;
        self.deadline = None;
        self.out.clear();
        self.actions.clear();
        self.current_out = None;
        self.state = ObexState::Idle;
    }
}

// Keep the helper available even when this crate's own logging is off: the
// macro is selected by `bt-classic-core`'s features, which another crate in the
// graph may have enabled. Without a backend the macros expand to nothing, so
// the helper is unused either way.
#[cfg_attr(not(any(feature = "log", feature = "defmt")), allow(dead_code))]
fn state_name(state: ObexState) -> &'static str {
    match state {
        ObexState::Idle => "idle",
        ObexState::WaitingForLink => "waiting-for-link",
        ObexState::WaitingForSecurity => "waiting-for-security",
        ObexState::Discovering => "discovering",
        ObexState::Connecting => "connecting",
        ObexState::Negotiating => "negotiating",
        ObexState::Connected => "connected",
        ObexState::Receiving => "receiving",
        ObexState::Disconnecting => "disconnecting",
        ObexState::Listening => "listening",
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
    use crate::header::id;
    use bt_classic_core::sdp::well_known;

    fn client() -> ObexSession {
        ObexSession::new(ObexRole::Client, ObexConfig::default()).unwrap()
    }

    fn server() -> ObexSession {
        ObexSession::new(ObexRole::Server, ObexConfig::default()).unwrap()
    }

    #[test]
    fn client_rejects_wrong_role() {
        let mut session = server();
        assert_eq!(
            session.connect(Instant::ZERO, ConnHandle::new(1).unwrap()),
            Err(Error::UnexpectedState)
        );
        let mut client = client();
        assert_eq!(client.listen(Instant::ZERO), Err(Error::UnexpectedState));
    }

    #[test]
    fn ignores_sdp_events_from_another_profiles_discovery() {
        let mut session: ObexSession = ObexSession::new(
            ObexRole::Client,
            ObexConfig {
                security: None,
                ..ObexConfig::default()
            },
        )
        .unwrap();
        let handle = ConnHandle::new(1).unwrap();
        session
            .connect_direct(Instant::ZERO, handle, bip_sdp::PSM)
            .unwrap();
        assert_eq!(session.state, ObexState::Connecting);

        // A profile may run its own SDP discovery on the same link after a
        // direct-PSM connect. An unrelated SDP completion must not abort the
        // pending OBEX connection.
        session
            .handle_core_event(
                Instant::ZERO,
                &Event::SdpComplete {
                    handle,
                    total_records: 1,
                },
            )
            .unwrap();
        session
            .handle_core_event(
                Instant::ZERO,
                &Event::SdpError {
                    handle,
                    error: bt_classic_core::SdpError::Malformed,
                },
            )
            .unwrap();
        assert_eq!(session.state, ObexState::Connecting);
    }

    #[test]
    fn builds_a_connect_request() {
        let mut session = client();
        session.handle = Some(ConnHandle::new(1).unwrap());
        session.cid = Some(ChannelId::new(0x40).unwrap());
        session.mtu = 512;
        session.send_connect_request().unwrap();
        let message = session.out.pop_front().unwrap();
        assert_eq!(message.data[0], packet::opcode::CONNECT);
        assert_eq!(message.data[3], VERSION);
        assert_eq!(u16::from_be_bytes([message.data[5], message.data[6]]), 512);
    }

    #[test]
    fn client_get_includes_type_handle_and_srm() {
        let mut session = client();
        session.handle = Some(ConnHandle::new(1).unwrap());
        session.cid = Some(ChannelId::new(0x40).unwrap());
        session.mtu = 512;
        session.connection_id = 0x40;
        session.state = ObexState::Connected;
        session.session_active = true;
        session.config.srm = true;
        session
            .get(Instant::ZERO, b"x-bt/img-img", Some(b"7"), Some(b"JPEG"))
            .unwrap();
        let message = session.out.pop_front().unwrap();
        let packet = Message::parse(message.as_slice()).unwrap();
        assert_eq!(
            packet.request_opcode(),
            RequestOpcode::Get { final_packet: true }
        );
        let headers = packet.headers();
        let mut saw_type = false;
        let mut saw_handle = false;
        let mut saw_srm = false;
        for header in headers {
            let header = header.unwrap();
            match header.id() {
                id::TYPE => {
                    let mut text = [0u8; 16];
                    let len = header.decode_ascii(&mut text).unwrap();
                    assert_eq!(&text[..len], b"x-bt/img-img");
                    saw_type = true;
                }
                id::IMAGE_HANDLE => {
                    let mut text = [0u8; 16];
                    let len = header.decode_ascii(&mut text).unwrap();
                    assert_eq!(&text[..len], b"7");
                    saw_handle = true;
                }
                id::SRM => {
                    assert_eq!(header.as_u8(), Some(1));
                    saw_srm = true;
                }
                _ => {}
            }
        }
        assert!(saw_type && saw_handle && saw_srm);
    }

    #[test]
    fn server_emits_connect_and_requests() {
        let mut session = server();
        let handle = ConnHandle::new(1).unwrap();
        let cid = ChannelId::new(0x40).unwrap();
        session.handle = Some(handle);
        session.cid = Some(cid);
        session.mtu = 512;
        session.session_active = true;
        session.state = ObexState::Negotiating;

        // CONNECT with the cover-art target.
        let mut buffer = [0u8; 64];
        let mut writer = PacketWriter::request(&mut buffer, packet::opcode::CONNECT).unwrap();
        writer.push(&[VERSION, 0, 0x02, 0x00]).unwrap();
        writer
            .add_target(&well_known::COVER_ART_OBEX.to_128())
            .unwrap();
        let packet = writer.finish().unwrap();
        session.on_data(cid, packet).unwrap();
        assert_eq!(session.state, ObexState::Connected);

        // The response must echo the request's Target UUID in a Who header;
        // Zephyr's cover-art client rejects a connection without it.
        let response = session.out.pop_front().unwrap();
        let response = Message::parse(response.as_slice()).unwrap();
        let target = well_known::COVER_ART_OBEX.to_128();
        let mut saw_who = false;
        for header in response.headers_after(4) {
            let header = header.unwrap();
            if header.id() == id::WHO {
                assert_eq!(header.value(), &target[..]);
                saw_who = true;
            }
        }
        assert!(saw_who, "the CONNECT response must include a Who header");

        let Some(ObexEvent::Connected { .. }) = session.poll_event() else {
            panic!("expected Connected");
        };

        // GET image.
        let mut buffer = [0u8; 64];
        let mut writer = PacketWriter::request(&mut buffer, packet::opcode::GET_FINAL).unwrap();
        writer.add_connection_id(session.connection_id).unwrap();
        writer.add_type(b"x-bt/img-img").unwrap();
        writer.add_image_handle(b"7").unwrap();
        let packet = writer.finish().unwrap();
        session.on_data(cid, packet).unwrap();
        match session.poll_event() {
            Some(ObexEvent::Request { request, .. }) => {
                assert!(matches!(
                    request.operation,
                    ObexOperation::Get { final_packet: true }
                ));
                assert_eq!(
                    request.headers.object_type.unwrap().as_slice(),
                    b"x-bt/img-img"
                );
                assert_eq!(request.headers.image_handle.unwrap().as_slice(), b"7");
            }
            other => panic!("expected Request, got {other:?}"),
        }
    }

    #[test]
    fn server_parses_put_set_path_and_abort() {
        let mut session = server();
        let handle = ConnHandle::new(1).unwrap();
        let cid = ChannelId::new(0x40).unwrap();
        session.handle = Some(handle);
        session.cid = Some(cid);
        session.mtu = 512;
        session.connection_id = 0x40;
        session.session_active = true;
        session.state = ObexState::Connected;

        // PUT_FINAL with Name, Type, Length, and EndOfBody.
        let mut buffer = [0u8; 128];
        let mut writer = PacketWriter::request(&mut buffer, packet::opcode::PUT_FINAL).unwrap();
        writer.add_connection_id(0x40).unwrap();
        writer.add_name(b"note.txt").unwrap();
        writer.add_type(b"text/plain").unwrap();
        writer.add_length(5).unwrap();
        writer.add_body(b"hello", true).unwrap();
        let packet = writer.finish().unwrap();
        session.on_data(cid, packet).unwrap();
        match session.poll_event() {
            Some(ObexEvent::Request { request, .. }) => {
                assert!(matches!(
                    request.operation,
                    ObexOperation::Put { final_packet: true }
                ));
                assert_eq!(request.headers.name.unwrap().as_slice(), b"note.txt");
                assert_eq!(
                    request.headers.object_type.unwrap().as_slice(),
                    b"text/plain"
                );
                assert_eq!(request.headers.length, Some(5));
            }
            other => panic!("expected PUT request, got {other:?}"),
        }
        match session.poll_event() {
            Some(ObexEvent::Data { data, end, .. }) => {
                assert_eq!(data, b"hello");
                assert!(end);
            }
            other => panic!("expected PUT body, got {other:?}"),
        }
        session
            .respond(Instant::ZERO, ResponseCode::Success, None, None, &[], false)
            .unwrap();
        let response = session.out.pop_front().unwrap();
        assert_eq!(response.data[0], packet::response::SUCCESS);

        // SETPATH and ABORT are exposed as requests.
        let mut buffer = [0u8; 32];
        let mut writer = PacketWriter::request(&mut buffer, packet::opcode::SETPATH).unwrap();
        writer.push(&[0, 0]).unwrap();
        writer.add_connection_id(0x40).unwrap();
        let packet = writer.finish().unwrap();
        session.on_data(cid, packet).unwrap();
        assert!(matches!(
            session.poll_event(),
            Some(ObexEvent::Request {
                request: ObexRequest {
                    operation: ObexOperation::SetPath { flags: 0 },
                    ..
                },
                ..
            })
        ));

        let mut buffer = [0u8; 16];
        let mut writer = PacketWriter::request(&mut buffer, packet::opcode::ABORT).unwrap();
        writer.add_connection_id(0x40).unwrap();
        let packet = writer.finish().unwrap();
        session.on_data(cid, packet).unwrap();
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
    }

    #[test]
    fn client_builds_put_set_path_and_abort_packets() {
        let mut session = client();
        session.handle = Some(ConnHandle::new(1).unwrap());
        session.cid = Some(ChannelId::new(0x40).unwrap());
        session.mtu = 512;
        session.connection_id = 0x40;
        session.session_active = true;
        session.state = ObexState::Connected;

        session
            .put(
                Instant::ZERO,
                Some(b"note.txt"),
                Some(b"text/plain"),
                Some(5),
                b"hello",
                true,
            )
            .unwrap();
        let message = session.out.pop_front().unwrap();
        let packet = Message::parse(message.as_slice()).unwrap();
        assert_eq!(
            packet.request_opcode(),
            RequestOpcode::Put { final_packet: true }
        );
        assert!(
            packet
                .headers()
                .any(|header| header.unwrap().id() == id::END_OF_BODY)
        );

        // Reset the active operation for the next command.
        session.active = None;
        session.state = ObexState::Connected;
        session.set_path(Instant::ZERO, 1).unwrap();
        let message = session.out.pop_front().unwrap();
        let packet = Message::parse(message.as_slice()).unwrap();
        assert_eq!(packet.request_opcode(), RequestOpcode::SetPath);
        assert_eq!(packet.set_path_flags(), Some(1));

        session.active = None;
        session.state = ObexState::Connected;
        session.abort(Instant::ZERO).unwrap();
        let message = session.out.pop_front().unwrap();
        let packet = Message::parse(message.as_slice()).unwrap();
        assert_eq!(packet.request_opcode(), RequestOpcode::Abort);
    }

    #[test]
    fn server_tracks_srm_and_continuation_state() {
        let mut session = server();
        let handle = ConnHandle::new(1).unwrap();
        let cid = ChannelId::new(0x40).unwrap();
        session.handle = Some(handle);
        session.cid = Some(cid);
        session.mtu = 512;
        session.connection_id = 0x40;
        session.session_active = true;
        session.state = ObexState::Connected;

        // Without SRM, a Continue response waits for another GET.
        session
            .respond(
                Instant::ZERO,
                ResponseCode::Continue,
                Some(b"x-bt/img-img"),
                Some(2),
                b"a",
                false,
            )
            .unwrap();
        session.out.clear();
        assert!(session.server_continue_pending);
        assert_eq!(
            session.respond(
                Instant::ZERO,
                ResponseCode::Continue,
                None,
                None,
                b"b",
                false,
            ),
            Err(Error::UnexpectedState)
        );
        session.server_continue_pending = false;
        session
            .respond(Instant::ZERO, ResponseCode::Success, None, None, b"b", true)
            .unwrap();
        session.out.clear();

        // With SRM, all chunks are queued, and a final response resets SRM.
        session.srm = SrmState::Requested;
        session
            .respond(
                Instant::ZERO,
                ResponseCode::Continue,
                Some(b"x-bt/img-img"),
                Some(2),
                b"a",
                false,
            )
            .unwrap();
        session.out.clear();
        assert!(matches!(session.srm, SrmState::Active));
        assert!(!session.server_continue_pending);
        session
            .respond(Instant::ZERO, ResponseCode::Success, None, None, b"b", true)
            .unwrap();
        assert!(matches!(session.srm, SrmState::Disabled));
    }

    #[test]
    fn server_clamps_a_peer_mopl_larger_than_the_l2cap_mtu() {
        let mut session = server();
        let handle = ConnHandle::new(1).unwrap();
        let cid = ChannelId::new(0x40).unwrap();
        session.handle = Some(handle);
        session.cid = Some(cid);
        session.mtu = 64;
        session.session_active = true;
        session.state = ObexState::Negotiating;

        // Android and iOS advertise the maximum MOPL regardless of the L2CAP
        // receive MTU they negotiated.
        let mut buffer = [0u8; 16];
        let mut writer = PacketWriter::request(&mut buffer, packet::opcode::CONNECT).unwrap();
        writer.push(&[VERSION, 0, 0xff, 0xff]).unwrap();
        let packet = writer.finish().unwrap();
        session.on_data(cid, packet).unwrap();

        assert_eq!(session.state(), ObexState::Connected);
        assert_eq!(session.peer_max_packet(), 64);
        assert_eq!(session.outgoing_max_packet(), 64);
    }

    #[test]
    fn outgoing_packets_are_bounded_by_the_peer_l2cap_mtu() {
        let mut session = server();
        let handle = ConnHandle::new(1).unwrap();
        let cid = ChannelId::new(0x40).unwrap();
        session.handle = Some(handle);
        session.cid = Some(cid);
        session.connection_id = 0x40;
        session.session_active = true;
        session.state = ObexState::Connected;
        // Android and iOS advertise an MOPL that exceeds their L2CAP receive
        // MTU. Sending a packet up to that MOPL would make `l2cap_send`
        // reject the SDU after the OBEX layer accepted it.
        session.mtu = 64;
        session.peer_max_packet = session.effective_packet_limit(u16::MAX);
        assert_eq!(session.peer_max_packet, 64);
        assert_eq!(session.outgoing_max_packet(), 64);

        let body = [0u8; 120];
        assert_eq!(
            session.respond(
                Instant::ZERO,
                ResponseCode::Continue,
                None,
                None,
                &body,
                false,
            ),
            Err(Error::NoResources)
        );
        assert!(session.out.is_empty());

        let body = [0u8; 40];
        session
            .respond(
                Instant::ZERO,
                ResponseCode::Continue,
                None,
                None,
                &body,
                false,
            )
            .unwrap();
        assert_eq!(session.out.len(), 1);
    }

    #[test]
    fn server_streams_body_chunks() {
        let mut session = server();
        let handle = ConnHandle::new(1).unwrap();
        let cid = ChannelId::new(0x40).unwrap();
        session.handle = Some(handle);
        session.cid = Some(cid);
        session.mtu = 512;
        session.connection_id = 0x40;
        session.session_active = true;
        session.state = ObexState::Connected;
        session.config.srm = true;
        session.srm = SrmState::Requested;

        session
            .respond(
                Instant::ZERO,
                ResponseCode::Continue,
                Some(b"x-bt/img-img"),
                Some(3),
                b"ab",
                false,
            )
            .unwrap();
        let first = session.out.pop_front().unwrap();
        let message = Message::parse(first.as_slice()).unwrap();
        assert_eq!(message.response_code(), ResponseCode::Continue);
        let mut saw_srm = false;
        let mut saw_body = false;
        for header in message.headers() {
            let header = header.unwrap();
            if header.id() == id::SRM {
                assert_eq!(header.as_u8(), Some(1));
                saw_srm = true;
            }
            if header.id() == id::BODY {
                assert_eq!(header.value(), b"ab");
                saw_body = true;
            }
        }
        assert!(saw_srm && saw_body);

        session
            .respond(Instant::ZERO, ResponseCode::Success, None, None, b"c", true)
            .unwrap();
        let last = session.out.pop_front().unwrap();
        let message = Message::parse(last.as_slice()).unwrap();
        assert_eq!(message.response_code(), ResponseCode::Success);
        assert!(
            message
                .headers()
                .any(|header| header.unwrap().id() == id::END_OF_BODY)
        );
    }
}
