//! The L2CAP bearer transport for the OBEX protocol core.
//!
//! [`ObexL2capTransport`] owns only the L2CAP transport state: PSM/MTU policy,
//! security gating, and the connect/accept/listen/disconnect lifecycle. It does
//! **not** own an [`ObexSession`]; every operation that needs protocol state
//! takes a `&mut ObexSession`. This lets one session be shared by an L2CAP and
//! an RFCOMM transport in a dual-bearer facade.

use bt_classic_core::collections::Deque;
use bt_classic_core::{
    BdAddr, ChannelDirection, ChannelId, ConnHandle, ConnectionResult, Event, HostOps, Instant,
    L2capAction, L2capChannelParams, L2capEvent, LinkEvent, OwnerId, Psm, PsmPolicy,
    SecurityRequirements, SecurityState, Status,
};

use crate::error::Error;
use crate::profile::{GetRequest, ObexEvent, ObexRole, ObexState, PutRequest, ResponseSpec};
use crate::protocol::{DisconnectReason, ObexSession};

/// L2CAP bearer policy for one OBEX connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObexL2capConfig {
    /// Bearer-neutral OBEX policy.
    pub obex: crate::profile::ObexConfig,
    /// Required link security, or `None` to accept any link.
    pub security: Option<SecurityRequirements>,
    /// L2CAP parameters for the OBEX channel.
    pub params: L2capChannelParams,
}

impl ObexL2capConfig {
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
        params: L2capChannelParams::basic(bt_classic_core::DEFAULT_MTU),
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
    Connect {
        handle: ConnHandle,
        psm: u16,
        params: L2capChannelParams,
    },
    Accept {
        cid: ChannelId,
        params: L2capChannelParams,
    },
    Reject {
        cid: ChannelId,
        result: ConnectionResult,
    },
}

/// The L2CAP transport state for one OBEX connection.
///
/// `PACKET`, `BODY`, `EVENTS`, and `OUT` describe the [`ObexSession`] this
/// transport is used with; `ACTIONS` bounds queued L2CAP lifecycle actions.
pub struct ObexL2capTransport<
    const PACKET: usize = 512,
    const BODY: usize = 512,
    const ACTIONS: usize = 8,
    const EVENTS: usize = 8,
    const OUT: usize = 4,
> {
    role: ObexRole,
    config: ObexL2capConfig,
    local_psm: Psm,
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
    actions: Deque<QueuedAction, ACTIONS>,
    now: Instant,
}

/// The default L2CAP OBEX transport.
pub type DefaultObexL2capTransport = ObexL2capTransport<512, 512, 8, 8, 4>;

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> ObexL2capTransport<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    /// Creates an L2CAP transport.
    pub fn new(role: ObexRole, config: ObexL2capConfig) -> Result<Self, Error> {
        Self::new_with_psm(role, config, Psm::OBEX)
    }

    /// Creates an L2CAP transport with an explicit local PSM.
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
            actions: Deque::new(),
            now: Instant::ZERO,
        })
    }

    /// Returns the transport configuration.
    #[must_use]
    pub const fn config(&self) -> ObexL2capConfig {
        self.config
    }

    /// Returns the local PSM used for inbound channels.
    #[must_use]
    pub const fn psm(&self) -> u16 {
        self.local_psm.get()
    }

    /// Registers the OBEX PSM with the transport's channel policy.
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
    pub fn connection_id(&self, core: &ObexSession<PACKET, BODY, EVENTS, OUT>) -> Option<u32> {
        core.connection_id()
    }

    /// Returns the peer's maximum OBEX packet length.
    #[must_use]
    pub const fn peer_max_packet(&self, core: &ObexSession<PACKET, BODY, EVENTS, OUT>) -> u16 {
        core.peer_max_packet()
    }

    /// Returns the largest OBEX packet this transport will generate.
    pub fn outgoing_max_packet(&self, core: &ObexSession<PACKET, BODY, EVENTS, OUT>) -> u16 {
        core.outgoing_max_packet()
    }

    /// Returns the negotiated L2CAP MTU.
    #[must_use]
    pub const fn mtu(&self) -> u16 {
        self.mtu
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

    /// Returns the number of events dropped because the queue was full.
    #[must_use]
    pub const fn events_dropped(&self, core: &ObexSession<PACKET, BODY, EVENTS, OUT>) -> u32 {
        core.events_dropped()
    }

    /// Returns the number of malformed packets observed.
    #[must_use]
    pub const fn protocol_errors(&self, core: &ObexSession<PACKET, BODY, EVENTS, OUT>) -> u32 {
        core.protocol_errors()
    }

    /// Starts a client session against a known OBEX PSM.
    pub fn connect_direct(
        &mut self,
        core: &mut ObexSession<PACKET, BODY, EVENTS, OUT>,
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
            self.require_security(core);
            return Ok(());
        }
        self.begin_connect(handle, psm)
    }

    /// Returns whether the transport is accepting inbound OBEX channels.
    #[must_use]
    pub const fn is_listening(&self) -> bool {
        self.listening
    }

    /// Makes a server session ready to accept inbound OBEX channels.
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
        if self.handle.is_some() {
            if !self.security_satisfied() {
                self.require_security(core);
                return Ok(());
            }
            self.state = ObexState::Listening;
        } else {
            self.state = ObexState::WaitingForLink;
        }
        Ok(())
    }

    /// Closes the OBEX connection.
    pub fn disconnect(
        &mut self,
        core: &mut ObexSession<PACKET, BODY, EVENTS, OUT>,
        now: Instant,
    ) -> Result<(), Error> {
        self.now = now;
        if self.cid.is_none() {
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

    /// Consumes a normalised core event.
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
                    self.on_disconnected(core, handle, reason)
                }
                LinkEvent::SecurityState { handle, state } => self.on_security(handle, state),
                LinkEvent::SecurityRequired {
                    handle,
                    requirements,
                } => {
                    self.awaiting_security = true;
                    core.raise_security_required(u32::from(handle.raw()), requirements);
                    Ok(())
                }
            };
        }
        if let Some(l2cap) = event.l2cap() {
            return match l2cap {
                L2capEvent::Request { handle, cid, psm } => {
                    self.on_channel_request(core, handle, cid, psm)
                }
                L2capEvent::Opened {
                    handle,
                    cid,
                    psm,
                    mtu,
                    direction,
                } => self.on_channel_opened(core, handle, cid, psm, mtu, direction),
                L2capEvent::Data { cid, data, .. } => self.on_data(core, cid, data),
                L2capEvent::Closed { cid, reason, .. } => self.on_channel_closed(core, cid, reason),
                L2capEvent::TxReady { .. } => Ok(()),
            };
        }
        Ok(())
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

    /// Returns the next action to apply to the core.
    pub fn poll_action<'a>(
        &'a mut self,
        core: &'a mut ObexSession<PACKET, BODY, EVENTS, OUT>,
    ) -> Option<L2capAction<'a>> {
        if let Some(action) = self.actions.pop_front() {
            return Some(match action {
                QueuedAction::Connect {
                    handle,
                    psm,
                    params,
                } => L2capAction::Connect {
                    handle,
                    psm,
                    params,
                },
                QueuedAction::Accept { cid, params } => L2capAction::Accept { cid, params },
                QueuedAction::Reject { cid, result } => L2capAction::Reject { cid, result },
            });
        }

        if core.current_packet().is_none()
            && core.take_disconnect()
            && let Some(cid) = self.cid
        {
            return Some(L2capAction::Disconnect { cid });
        }
        if let Some(packet) = core.poll_packet() {
            let cid = self.cid?;
            return Some(L2capAction::Send { cid, data: packet });
        }
        None
    }

    /// Returns whether an action is queued.
    #[must_use]
    pub fn has_action(&self, core: &ObexSession<PACKET, BODY, EVENTS, OUT>) -> bool {
        !self.actions.is_empty() || core.current_packet().is_some()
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
        if !self.security_satisfied() {
            self.require_security(core);
            return Ok(());
        }
        self.link_ready()
    }

    fn on_disconnected(
        &mut self,
        core: &mut ObexSession<PACKET, BODY, EVENTS, OUT>,
        handle: ConnHandle,
        reason: Status,
    ) -> Result<(), Error> {
        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        core.disconnected(self.now, DisconnectReason::from(reason));
        self.reset_link(core);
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
                Ok(())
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
        core: &mut ObexSession<PACKET, BODY, EVENTS, OUT>,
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
            return self.push_action(QueuedAction::Reject {
                cid,
                result: ConnectionResult::NoResourcesAvailable,
            });
        }
        if self.cid.is_some() {
            return self.push_action(QueuedAction::Reject {
                cid,
                result: ConnectionResult::NoResourcesAvailable,
            });
        }
        if !self.security_satisfied() {
            self.require_security(core);
            return self.push_action(QueuedAction::Reject {
                cid,
                result: ConnectionResult::SecurityBlock,
            });
        }
        self.state = ObexState::Connecting;
        self.push_action(QueuedAction::Accept {
            cid,
            params: self.config.params,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn on_channel_opened(
        &mut self,
        core: &mut ObexSession<PACKET, BODY, EVENTS, OUT>,
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        mtu: u16,
        direction: ChannelDirection,
    ) -> Result<(), Error> {
        if psm == bt_classic_core::sdp::SDP_PSM {
            return Ok(());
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
        core.set_bearer_max_packet(mtu);
        core.connected_with_link(self.now, u32::from(handle.raw()), u32::from(cid.raw()));
        self.state = ObexState::Negotiating;
        Ok(())
    }

    fn on_data(
        &mut self,
        core: &mut ObexSession<PACKET, BODY, EVENTS, OUT>,
        cid: ChannelId,
        data: &[u8],
    ) -> Result<(), Error> {
        if self.cid != Some(cid) {
            return Ok(());
        }
        let result = core.received(self.now, data);
        self.sync_state(core);
        result
    }

    fn on_channel_closed(
        &mut self,
        core: &mut ObexSession<PACKET, BODY, EVENTS, OUT>,
        cid: ChannelId,
        reason: Status,
    ) -> Result<(), Error> {
        if self.cid != Some(cid) {
            return Ok(());
        }
        core.disconnected(self.now, DisconnectReason::from(reason));
        self.cid = None;
        self.mtu = 0;
        core.set_bearer_max_packet(0);
        self.state = if self.role == ObexRole::Server && self.listening {
            ObexState::Listening
        } else {
            ObexState::Idle
        };
        Ok(())
    }

    fn begin_connect(&mut self, handle: ConnHandle, psm: u16) -> Result<(), Error> {
        self.connect_psm = Some(psm);
        self.state = ObexState::Connecting;
        self.push_action(QueuedAction::Connect {
            handle,
            psm,
            params: self.config.params,
        })
    }

    fn sync_state(&mut self, core: &ObexSession<PACKET, BODY, EVENTS, OUT>) {
        if self.cid.is_none() {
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

    fn reset_link(&mut self, core: &mut ObexSession<PACKET, BODY, EVENTS, OUT>) {
        self.handle = None;
        self.addr = None;
        self.cid = None;
        self.mtu = 0;
        self.security = SecurityState::NONE;
        self.awaiting_security = false;
        self.connect_requested = false;
        self.connect_psm = None;
        self.actions.clear();
        core.set_bearer_max_packet(0);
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
