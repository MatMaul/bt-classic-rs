//! The L2CAP bearer adapter for the OBEX protocol core.
//!
//! One [`ObexL2cap`] owns the transport state for one OBEX connection over one
//! L2CAP channel: SDP discovery, PSM/MTU policy, security gating, and the
//! connect/accept/listen/disconnect lifecycle. It feeds one complete L2CAP SDU
//! to [`ObexSession::received`] and turns [`ObexSession::poll_packet`] into
//! [`L2capAction::Send`].

use bt_classic_core::collections::Deque;
use bt_classic_core::{
    BdAddr, ChannelDirection, ChannelId, ConnHandle, ConnectionResult, CoreEventHandler, Event,
    HostOps, Instant, L2capAction, L2capChannelParams, L2capEvent, LinkEvent, Listening, OwnerId,
    Psm, PsmPolicy, Registrar, SdpEvent, SecurityRequirements, SecurityState, Status, Timeline,
    Uuid, sdp::SDP_PSM,
};

use crate::error::Error;
use crate::profile::{
    GetRequest, ObexConfig, ObexEvent, ObexRequest, ObexResponse, ObexRole, ObexState, PutRequest,
    ResponseSpec,
};
use crate::protocol::{DisconnectReason, ObexSession};
use crate::sdp::{self, Discovery, SdpAction};

/// L2CAP bearer policy for one OBEX connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObexL2capConfig {
    /// Bearer-neutral OBEX policy.
    pub obex: ObexConfig,
    /// Required link security, or `None` to accept any link.
    pub security: Option<SecurityRequirements>,
    /// L2CAP parameters for the OBEX channel.
    pub params: L2capChannelParams,
    /// Service UUID searched during client discovery.
    pub discovery_uuid: Uuid,
    /// Maximum SDP response size.
    pub sdp_max_bytes: u16,
}

impl ObexL2capConfig {
    /// The default configuration.
    pub const DEFAULT: Self = Self {
        obex: ObexConfig::DEFAULT,
        security: Some(SecurityRequirements {
            authentication: true,
            encryption: true,
            mitm_protection: false,
            authorization: false,
        }),
        params: L2capChannelParams::basic(bt_classic_core::DEFAULT_MTU),
        discovery_uuid: bt_classic_core::well_known::IMAGING_RESPONDER,
        sdp_max_bytes: 512,
    };

    /// Returns the PSM policy for inbound OBEX channels.
    #[must_use]
    pub const fn psm_policy(&self) -> PsmPolicy {
        let mut policy = PsmPolicy::from_channel_params(self.params);
        if let Some(security) = self.security {
            policy.security = security;
        }
        policy
    }
}

impl Default for ObexL2capConfig {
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

/// A sans-IO OBEX connection over L2CAP.
///
/// `PACKET`, `BODY`, `ACTIONS`, `EVENTS`, and `OUT` are the corresponding OBEX
/// core capacities. `ACTIONS` also bounds queued SDP/L2CAP lifecycle actions.
pub struct ObexL2cap<
    const PACKET: usize = 512,
    const BODY: usize = 512,
    const ACTIONS: usize = 8,
    const EVENTS: usize = 8,
    const OUT: usize = 4,
> {
    role: ObexRole,
    config: ObexL2capConfig,
    local_psm: Psm,
    core: ObexSession<PACKET, BODY, EVENTS, OUT>,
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
    discovery: Discovery,
    actions: Deque<QueuedAction, ACTIONS>,
    events: Deque<QueuedEvent<BODY>, EVENTS>,
    current_event: Option<QueuedEvent<BODY>>,
    now: Instant,
    discovery_deadline: Option<Instant>,
    events_dropped: u32,
}

/// The default L2CAP OBEX adapter capacities.
pub type DefaultObexL2cap = ObexL2cap<512, 512, 8, 8, 4>;

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> bt_classic_core::ActionSource for ObexL2cap<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    type Action<'a>
        = L2capAction<'a>
    where
        Self: 'a;

    fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        ObexL2cap::poll_action(self)
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> ObexL2cap<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    /// Creates an L2CAP OBEX adapter.
    pub fn new(role: ObexRole, config: ObexL2capConfig) -> Result<Self, Error> {
        Self::new_with_psm(role, config, Psm::OBEX)
    }

    /// Creates an L2CAP OBEX adapter with an explicit local PSM.
    ///
    /// The PSM is used for inbound channels and for [`Self::register_psms`]. A
    /// client that discovers the peer over SDP still connects to the PSM
    /// advertised by the peer's service record.
    pub fn new_with_psm(
        role: ObexRole,
        config: ObexL2capConfig,
        local_psm: Psm,
    ) -> Result<Self, Error> {
        if ACTIONS == 0 || EVENTS == 0 {
            return Err(Error::InvalidParameter);
        }
        Ok(Self {
            role,
            config,
            local_psm,
            core: ObexSession::new(role, config.obex)?,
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
            discovery: sdp::discovery(config.discovery_uuid),
            actions: Deque::new(),
            events: Deque::new(),
            current_event: None,
            now: Instant::ZERO,
            discovery_deadline: None,
            events_dropped: 0,
        })
    }

    /// Returns the adapter configuration.
    #[must_use]
    pub const fn config(&self) -> ObexL2capConfig {
        self.config
    }

    /// Returns the local PSM used for inbound channels.
    #[must_use]
    pub const fn psm(&self) -> u16 {
        self.local_psm.get()
    }

    /// Registers the OBEX PSM with the adapter's channel policy.
    pub fn register_psms(
        &self,
        stack: &mut impl HostOps,
        owner: OwnerId,
    ) -> Result<(), bt_classic_core::Error> {
        stack.register_psm_for(self.local_psm, owner, self.config.psm_policy())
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

    /// Returns the peer address reported with the ACL link.
    #[must_use]
    pub const fn addr(&self) -> Option<BdAddr> {
        self.addr
    }

    /// Returns the local L2CAP channel used by the OBEX connection.
    #[must_use]
    pub const fn channel(&self) -> Option<ChannelId> {
        self.cid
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

    /// Returns the negotiated L2CAP MTU.
    #[must_use]
    pub const fn mtu(&self) -> u16 {
        self.mtu
    }

    /// Returns the largest OBEX packet this adapter will generate.
    #[must_use]
    pub fn outgoing_max_packet(&self) -> u16 {
        self.core.outgoing_max_packet()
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

    /// Returns the number of events dropped because the queue was full.
    #[must_use]
    pub const fn events_dropped(&self) -> u32 {
        self.events_dropped
            .saturating_add(self.core.events_dropped())
    }

    /// Returns the number of malformed packets observed.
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
        self.connect_psm = None;
        if !self.security_satisfied() {
            self.require_security();
            return Ok(());
        }
        self.begin_discovery(handle)
    }

    /// Starts a client session against a known OBEX PSM.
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
        if !self.security_satisfied() {
            self.require_security();
            return Ok(());
        }
        self.begin_connect(handle, psm)
    }

    /// Returns whether the adapter is accepting inbound OBEX channels.
    #[must_use]
    pub const fn is_listening(&self) -> bool {
        self.listening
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
        if self.cid.is_none() {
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

    /// Consumes a normalised core event.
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
                    sdp::parse_record(attributes)
                        .map(|info| info.usable_for_l2cap().then_some(info))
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
                    Ok(info) => {
                        let psm = info.l2cap_psm.unwrap_or(sdp::PSM);
                        self.begin_connect(handle, psm)
                    }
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

    /// Returns the next action to apply to the core.
    pub fn poll_action(&mut self) -> Option<L2capAction<'_>> {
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
            });
        }

        if self.core.current_packet().is_none()
            && self.core.take_disconnect()
            && let Some(cid) = self.cid
        {
            return Some(L2capAction::Disconnect { cid });
        }
        if let Some(packet) = self.core.poll_packet() {
            let cid = self.cid?;
            return Some(L2capAction::Send { cid, data: packet });
        }
        None
    }

    /// Returns whether an action is queued.
    #[must_use]
    pub fn has_action(&self) -> bool {
        !self.actions.is_empty()
            || self.core.current_packet().is_some()
            || self.discovery.is_active()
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
        self.core
            .disconnected(self.now, DisconnectReason::from(reason));
        self.drain_core_events();
        self.reset_link();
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
        if psm != self.local_psm.get() {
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
            if self.role != ObexRole::Client || direction != ChannelDirection::Outbound {
                return Ok(());
            }
            self.discovery
                .on_channel_opened(handle, cid, psm, direction);
            return self.drain_sdp();
        }

        let expected = self.connect_psm.unwrap_or(self.local_psm.get());
        if psm != expected {
            return Ok(());
        }
        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        if self.cid.is_some() {
            return Ok(());
        }
        if self.role == ObexRole::Server && direction != ChannelDirection::Inbound {
            return Ok(());
        }
        self.handle = Some(handle);
        self.cid = Some(cid);
        self.mtu = mtu;
        self.core.set_bearer_max_packet(mtu);
        self.core.connected(self.now, u32::from(cid.raw()));
        self.state = ObexState::Negotiating;
        self.drain_core_events();
        Ok(())
    }

    fn on_data(&mut self, cid: ChannelId, data: &[u8]) -> Result<(), Error> {
        if self.cid != Some(cid) {
            return Ok(());
        }
        let result = self.core.received(self.now, data);
        self.drain_core_events();
        self.sync_state();
        result
    }

    fn on_channel_closed(&mut self, cid: ChannelId, reason: Status) -> Result<(), Error> {
        if let Err(error) = self.discovery.on_channel_closed(cid).map_err(Error::from) {
            self.emit(QueuedEvent::Error(error));
            if self.role == ObexRole::Client && matches!(self.state, ObexState::Discovering) {
                self.state = ObexState::Idle;
                self.discovery_deadline = None;
            }
        }
        if self.cid != Some(cid) {
            return Ok(());
        }
        self.core
            .disconnected(self.now, DisconnectReason::from(reason));
        self.drain_core_events();
        self.cid = None;
        self.mtu = 0;
        self.core.set_bearer_max_packet(0);
        self.state = if self.role == ObexRole::Server && self.listening {
            ObexState::Listening
        } else {
            ObexState::Idle
        };
        Ok(())
    }

    fn begin_discovery(&mut self, handle: ConnHandle) -> Result<(), Error> {
        self.discovery
            .start_with(handle, self.config.discovery_uuid)?;
        self.state = ObexState::Discovering;
        self.discovery_deadline = Some(self.now.wrapping_add(self.config.obex.response_timeout));
        self.drain_sdp()
    }

    fn begin_connect(&mut self, handle: ConnHandle, psm: u16) -> Result<(), Error> {
        self.connect_psm = Some(psm);
        self.state = ObexState::Connecting;
        self.discovery_deadline = None;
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
        if self.cid.is_none() {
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
        self.discovery_deadline = None;
        self.actions.clear();
        self.core.set_bearer_max_packet(0);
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
> CoreEventHandler for ObexL2cap<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    type Error = Error;

    fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Self::Error> {
        ObexL2cap::handle_core_event(self, now, event)
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> Registrar for ObexL2cap<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    fn register<S: HostOps>(&self, stack: &mut S, owner: OwnerId) -> Result<(), Error> {
        self.register_psms(stack, owner).map_err(Error::Core)
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> Timeline for ObexL2cap<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    fn handle_timeout(&mut self, now: Instant) {
        ObexL2cap::handle_timeout(self, now);
    }

    fn next_deadline(&self) -> Option<Instant> {
        ObexL2cap::next_deadline(self)
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> Listening for ObexL2cap<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    fn listen(&mut self, now: Instant) -> Result<(), Error> {
        ObexL2cap::listen(self, now)
    }

    fn is_listening(&self) -> bool {
        ObexL2cap::is_listening(self)
    }
}
