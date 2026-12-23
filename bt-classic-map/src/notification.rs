//! The MAP Message Notification Service (MNS) facades.
//!
//! MNS is the event-report channel that runs alongside MAS. The MCE hosts an
//! MNS OBEX server and the MSE opens an OBEX client connection to it and sends
//! `x-bt/MAP-event-report` objects with `PUT`.
//!
//! [`MapNotificationServer`] is the MCE-side facade: it accepts an inbound MNS
//! connection and exposes each event-report request and body chunk to the
//! application. [`MapNotificationClient`] is the MSE-side facade: it discovers
//! or connects to the peer MNS and sends event reports.

use bt_classic_core::{
    CoreEventHandler, Event, HostOps, L2capEvent, LinkEvent, Listening, OwnerId, Registrar,
    SdpEvent, Timeline, sdp::SDP_PSM,
};
use bt_classic_obex::sdp::{Bearer, BearerPreference};
use bt_classic_obex::{
    DualBearer, ObexAction, ObexBearer, ObexEvent, ObexL2capConfig, ObexL2capTransport,
    ObexRfcommConfig, ObexRfcommTransport, ObexRole, ObexSession, ObexState, PutRequest,
    ResponseCode, ResponseSpec,
};
use bt_classic_rfcomm::{RfcommEvent, ServerChannel};
use bt_core::{ConnHandle, Instant};

use crate::Error;
use crate::params::ApplicationParameters;
use crate::profile::{MNS_TARGET, MapConfig, MapRequest, ObjectType};
use crate::sdp::{self, Discovery};

/// An application-visible MNS client event.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotificationClientEvent<'a> {
    /// The OBEX connection to the peer MNS is established.
    Connected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// OBEX connection identifier.
        connection_id: u32,
    },
    /// The peer answered an event report.
    Response {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The response code.
        code: ResponseCode,
    },
    /// An event report completed.
    Complete {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The final response code.
        response: ResponseCode,
    },
    /// The connection closed.
    Disconnected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// HCI disconnect reason.
        reason: bt_core::Status,
    },
    /// The link does not satisfy the configured security policy.
    SecurityRequired {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Missing requirements.
        requirements: bt_classic_core::SecurityRequirements,
    },
    /// A recoverable or terminal profile error.
    Error(Error),
    /// A body chunk was received unexpectedly.
    Data {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Chunk bytes.
        data: &'a [u8],
        /// Whether this chunk ended the object.
        end: bool,
    },
}

/// An application-visible MNS server event.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotificationServerEvent<'a> {
    /// The OBEX connection is established.
    Connected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// OBEX connection identifier.
        connection_id: u32,
    },
    /// The peer sent an event-report request.
    Request {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The normalized request.
        request: MapRequest,
    },
    /// A body chunk of the event report was received.
    Data {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Chunk bytes.
        data: &'a [u8],
        /// Whether this chunk ended the object.
        end: bool,
    },
    /// A request completed.
    Complete {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The response code.
        response: ResponseCode,
    },
    /// The connection closed.
    Disconnected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// HCI disconnect reason.
        reason: bt_core::Status,
    },
    /// The link does not satisfy the configured security policy.
    SecurityRequired {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Missing requirements.
        requirements: bt_classic_core::SecurityRequirements,
    },
    /// A recoverable or terminal profile error.
    Error(Error),
}

/// A sans-IO MNS client used by an MSE to send event reports.
pub struct MapNotificationClient<
    const PACKET: usize = 512,
    const BODY: usize = 512,
    const ACTIONS: usize = 8,
    const EVENTS: usize = 8,
    const OUT: usize = 4,
> {
    core: ObexSession<PACKET, BODY, EVENTS, OUT>,
    l2cap: ObexL2capTransport<PACKET, BODY, ACTIONS, EVENTS, OUT>,
    rfcomm: ObexRfcommTransport<PACKET, BODY, ACTIONS, EVENTS, OUT>,
    discovery: Discovery,
    preference: BearerPreference,
    bearer: Option<Bearer>,
    handle: Option<ConnHandle>,
    active: bool,
    error: Option<Error>,
    now: Instant,
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> bt_classic_obex::ObexActionSource for MapNotificationClient<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    fn poll_obex_action(&mut self) -> Option<ObexAction<'_>> {
        MapNotificationClient::poll_action(self)
    }

    fn obex_send_complete(&mut self, result: Result<(), bt_classic_rfcomm::Error>) {
        MapNotificationClient::send_complete(self, result);
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> MapNotificationClient<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    /// Creates an MNS client.
    pub fn new(config: MapConfig) -> Result<Self, Error> {
        let mut obex = config.obex;
        obex.target = Some(MNS_TARGET);
        let core = ObexSession::new(ObexRole::Client, obex)?;
        let l2cap = ObexL2capTransport::new_with_psm(
            ObexRole::Client,
            ObexL2capConfig {
                obex,
                security: config.security,
                params: config.l2cap_params,
            },
            config.mns_psm,
        )?;
        let rfcomm = ObexRfcommTransport::new(
            ObexRole::Client,
            ObexRfcommConfig {
                obex,
                security: config.security,
                server_channel: config.mns_rfcomm_server_channel,
            },
        )?;
        Ok(Self {
            core,
            l2cap,
            rfcomm,
            discovery: sdp::mns_discovery(config.sdp_max_bytes),
            preference: config.preference,
            bearer: None,
            handle: None,
            active: false,
            error: None,
            now: Instant::ZERO,
        })
    }

    /// Returns the ACL connection handle.
    #[must_use]
    pub const fn handle(&self) -> Option<ConnHandle> {
        self.handle
    }

    /// Returns the selected OBEX bearer.
    #[must_use]
    pub const fn bearer(&self) -> Option<Bearer> {
        self.bearer
    }

    /// Returns the OBEX connection identifier.
    pub fn connection_id(&self) -> Option<u32> {
        self.core.connection_id()
    }

    /// Returns whether the OBEX connection is established.
    #[must_use]
    pub const fn is_connected(&self) -> bool {
        self.core.is_connected()
    }

    /// Returns the local L2CAP channel for the L2CAP bearer.
    #[must_use]
    pub const fn channel(&self) -> Option<bt_classic_core::ChannelId> {
        self.l2cap.channel()
    }

    /// Returns the local RFCOMM DLCI for the RFCOMM bearer.
    #[must_use]
    pub const fn dlci(&self) -> Option<u8> {
        self.rfcomm.dlci()
    }

    /// Returns the peer's maximum OBEX packet length.
    #[must_use]
    pub const fn peer_max_packet(&self) -> u16 {
        self.core.peer_max_packet()
    }

    /// Returns the number of dropped events.
    #[must_use]
    pub const fn events_dropped(&self) -> u32 {
        self.core.events_dropped()
    }

    /// Returns the number of malformed packets observed.
    #[must_use]
    pub const fn protocol_errors(&self) -> u32 {
        self.core.protocol_errors()
    }

    /// Registers the OBEX L2CAP PSM with the client's L2CAP bearer policy.
    pub fn register_psms(
        &self,
        stack: &mut impl bt_classic_core::HostOps,
        owner: OwnerId,
    ) -> Result<(), bt_core::Error> {
        self.l2cap.register_psms(stack, owner)
    }

    /// Discovers the peer MNS and connects.
    pub fn connect(&mut self, now: Instant, handle: ConnHandle) -> Result<(), Error> {
        self.now = now;
        if self.discovery.is_active() {
            return Err(Error::UnexpectedState);
        }
        self.handle = Some(handle);
        self.discovery.start(handle)?;
        Ok(())
    }

    /// Connects to a known MNS L2CAP PSM.
    pub fn connect_direct(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        psm: u16,
    ) -> Result<(), Error> {
        self.now = now;
        self.handle = Some(handle);
        self.bearer = Some(Bearer::L2cap { psm });
        self.l2cap
            .connect_direct(&mut self.core, now, handle, psm)?;
        Ok(())
    }

    /// Connects to a known MNS RFCOMM server channel.
    pub fn connect_channel(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        server_channel: ServerChannel,
    ) -> Result<(), Error> {
        self.now = now;
        self.handle = Some(handle);
        self.bearer = Some(Bearer::Rfcomm { server_channel });
        self.rfcomm
            .connect_channel(&mut self.core, now, handle, server_channel)?;
        Ok(())
    }

    /// Closes the MNS connection.
    pub fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        match self.bearer {
            Some(Bearer::L2cap { .. }) => self.l2cap.disconnect(&mut self.core, now)?,
            Some(Bearer::Rfcomm { .. }) => self.rfcomm.disconnect(&mut self.core, now)?,
            None => {}
        }
        Ok(())
    }

    /// Sends an event report for `instance_id`.
    ///
    /// The body may be sent in several calls; use [`Self::put_body`] for the
    /// continuation chunks.
    pub fn send_event(
        &mut self,
        now: Instant,
        instance_id: u8,
        body: &[u8],
        end_of_body: bool,
    ) -> Result<(), Error> {
        self.now = now;
        if !self.is_connected() || self.active {
            return Err(Error::UnexpectedState);
        }
        let parameters = ApplicationParameters {
            mas_instance_id: Some(instance_id),
            ..ApplicationParameters::new()
        };
        let mut encoded = [0u8; bt_classic_obex::MAX_APPLICATION_PARAMETERS];
        let length = parameters.encode(&mut encoded)?;
        let request = PutRequest {
            name: None,
            object_type: Some(ObjectType::EventReport.as_bytes()),
            length: None,
            application_parameters: (length != 0).then_some(&encoded[..length]),
            body,
            end_of_body,
        };
        match self.bearer {
            Some(Bearer::L2cap { .. }) => self.l2cap.put_with(&mut self.core, now, request)?,
            Some(Bearer::Rfcomm { .. }) => self.rfcomm.put_with(&mut self.core, now, request)?,
            None => return Err(Error::UnexpectedState),
        }
        self.active = true;
        Ok(())
    }

    /// Continues the active event report with another body chunk.
    pub fn put_body(&mut self, now: Instant, body: &[u8], end_of_body: bool) -> Result<(), Error> {
        self.now = now;
        if !self.active {
            return Err(Error::UnexpectedState);
        }
        match self.bearer {
            Some(Bearer::L2cap { .. }) => {
                self.l2cap
                    .put(&mut self.core, now, None, None, None, body, end_of_body)?
            }
            Some(Bearer::Rfcomm { .. }) => {
                self.rfcomm
                    .put(&mut self.core, now, None, None, None, body, end_of_body)?
            }
            None => return Err(Error::UnexpectedState),
        }
        Ok(())
    }

    /// Aborts the active event report.
    pub fn abort(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        match self.bearer {
            Some(Bearer::L2cap { .. }) => self.l2cap.abort(&mut self.core, now)?,
            Some(Bearer::Rfcomm { .. }) => self.rfcomm.abort(&mut self.core, now)?,
            None => return Err(Error::UnexpectedState),
        }
        Ok(())
    }

    /// Handles a normalized core event.
    pub fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error> {
        self.now = now;
        self.l2cap.handle_core_event(&mut self.core, now, event)?;
        self.rfcomm.handle_core_event(&mut self.core, now, event)?;
        match event.link() {
            Some(LinkEvent::Connected { handle, .. }) => {
                if self.handle.is_none() {
                    self.handle = Some(handle);
                }
            }
            Some(LinkEvent::Disconnected { .. }) => {
                self.discovery.reset();
                self.handle = None;
                self.active = false;
                self.bearer = None;
            }
            _ => {}
        }
        if let Some(l2cap) = event.l2cap() {
            match l2cap {
                L2capEvent::Opened {
                    handle,
                    cid,
                    psm,
                    direction,
                    ..
                } if psm == SDP_PSM => {
                    self.discovery
                        .on_channel_opened(handle, cid, psm, direction);
                }
                L2capEvent::Closed {
                    handle,
                    cid,
                    psm,
                    direction,
                    ..
                } if self
                    .discovery
                    .on_channel_closed(handle, cid, psm, direction)
                    .is_err() =>
                {
                    self.discovery.reset();
                }
                _ => {}
            }
        }
        if let Some(sdp) = event.sdp() {
            self.handle_sdp(sdp)?;
        }
        Ok(())
    }

    /// Consumes an RFCOMM event from the application's shared session.
    pub fn handle_rfcomm_event(
        &mut self,
        now: Instant,
        event: &RfcommEvent<'_>,
    ) -> Result<(), Error> {
        self.now = now;
        if matches!(self.bearer, Some(Bearer::L2cap { .. })) {
            return Ok(());
        }
        self.rfcomm
            .handle_rfcomm_event(&mut self.core, now, event)
            .map_err(Error::from)
    }

    /// Advances time-based state.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.now = now;
        self.l2cap.handle_timeout(&mut self.core, now);
        self.rfcomm.handle_timeout(&mut self.core, now);
    }

    /// Returns the next timer deadline.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.core.next_deadline()
    }

    /// Returns the next action to apply.
    pub fn poll_action(&mut self) -> Option<ObexAction<'_>> {
        if let Some(action) = self.discovery.pop_action() {
            return Some(ObexAction::L2cap(action));
        }
        match self.bearer {
            Some(Bearer::L2cap { .. }) => self
                .l2cap
                .poll_action(&mut self.core)
                .map(ObexAction::L2cap),
            Some(Bearer::Rfcomm { .. }) => self.rfcomm.poll_action(&mut self.core),
            None => None,
        }
    }

    /// Commits or retries the RFCOMM send most recently returned by
    /// [`Self::poll_action`].
    pub fn send_complete(&mut self, result: Result<(), bt_classic_rfcomm::Error>) {
        self.rfcomm.send_complete(&mut self.core, result);
    }

    /// Returns the next application event.
    pub fn poll_event(&mut self) -> Option<NotificationClientEvent<'_>> {
        if let Some(error) = self.error.take() {
            return Some(NotificationClientEvent::Error(error));
        }
        let event = match self.bearer {
            Some(Bearer::L2cap { .. }) => self.l2cap.poll_event(&mut self.core)?,
            Some(Bearer::Rfcomm { .. }) => self.rfcomm.poll_event(&mut self.core)?,
            None => return None,
        };
        Some(match event {
            ObexEvent::Connected {
                handle,
                connection_id,
                ..
            } => NotificationClientEvent::Connected {
                handle,
                connection_id,
            },
            ObexEvent::Response { handle, response } => NotificationClientEvent::Response {
                handle,
                code: response.code,
            },
            ObexEvent::Data { handle, data, end } => {
                NotificationClientEvent::Data { handle, data, end }
            }
            ObexEvent::Complete { handle, response } => {
                self.active = false;
                NotificationClientEvent::Complete { handle, response }
            }
            ObexEvent::Request { .. } => NotificationClientEvent::Error(Error::UnexpectedState),
            ObexEvent::Disconnected { handle, reason } => {
                self.active = false;
                self.bearer = None;
                NotificationClientEvent::Disconnected { handle, reason }
            }
            ObexEvent::SecurityRequired {
                handle,
                requirements,
            } => NotificationClientEvent::SecurityRequired {
                handle,
                requirements,
            },
            ObexEvent::Error(error) => {
                self.active = false;
                NotificationClientEvent::Error(error.into())
            }
        })
    }

    fn handle_sdp(&mut self, event: SdpEvent<'_>) -> Result<(), Error> {
        let handle = match event {
            SdpEvent::ServiceRecord { handle, .. }
            | SdpEvent::Complete { handle, .. }
            | SdpEvent::More { handle }
            | SdpEvent::Error { handle, .. } => handle,
        };
        if !self.discovery.owns_transaction(handle) {
            return Ok(());
        }
        match event {
            SdpEvent::ServiceRecord { attributes, .. } => {
                self.discovery.on_record(
                    sdp::parse_record_with_preference(attributes, self.preference)
                        .map(|info| info.usable_for_notification().then_some(info))
                        .map_err(|_| sdp::DiscoveryError::NotFound),
                );
            }
            SdpEvent::More { handle } => self.discovery.on_more(handle),
            SdpEvent::Complete { handle, .. } => {
                let result = self.discovery.on_complete(handle).map_err(Error::from);
                match result {
                    Ok(info) => match info.bearer {
                        Some(Bearer::L2cap { psm }) => {
                            self.bearer = Some(Bearer::L2cap { psm });
                            self.l2cap
                                .connect_direct(&mut self.core, self.now, handle, psm)?;
                        }
                        Some(Bearer::Rfcomm { server_channel }) => {
                            self.bearer = Some(Bearer::Rfcomm { server_channel });
                            self.rfcomm.connect_channel(
                                &mut self.core,
                                self.now,
                                handle,
                                server_channel,
                            )?;
                        }
                        None => {
                            self.set_error(Error::NotFound);
                        }
                    },
                    Err(error) => self.set_error(error),
                }
            }
            SdpEvent::Error { handle, error } => {
                let _ = self.discovery.on_error(handle, error);
                self.set_error(Error::Sdp(error));
            }
        }
        Ok(())
    }

    fn set_error(&mut self, error: Error) {
        if self.error.is_none() {
            self.error = Some(error);
        }
    }
}
impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> CoreEventHandler for MapNotificationClient<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    type Error = Error;

    fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Self::Error> {
        MapNotificationClient::handle_core_event(self, now, event)
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> Registrar for MapNotificationClient<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    fn register<S: HostOps>(&self, stack: &mut S, owner: OwnerId) -> Result<(), Error> {
        self.l2cap.register_psms(stack, owner)?;
        Ok(())
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> Timeline for MapNotificationClient<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    fn handle_timeout(&mut self, now: Instant) {
        MapNotificationClient::handle_timeout(self, now);
    }

    fn next_deadline(&self) -> Option<Instant> {
        MapNotificationClient::next_deadline(self)
    }
}
/// A sans-IO MNS server over one bearer.
///
/// Use the [`MapNotificationL2capServer`], [`MapNotificationRfcommServer`], or
/// [`MapNotificationServer`] aliases rather than naming this type directly.
pub struct MapNotificationBearerServer<B: ObexBearer> {
    core: B::Core,
    bearer: B,
    error: Option<Error>,
}

/// An MNS server that accepts both L2CAP and RFCOMM connections.
///
/// The first bearer to connect wins. Both transports share the same OBEX
/// session; use [`MapNotificationL2capServer`] or
/// [`MapNotificationRfcommServer`] when only one bearer is needed.
pub type MapNotificationServer<
    const PACKET: usize = 512,
    const BODY: usize = 512,
    const ACTIONS: usize = 8,
    const EVENTS: usize = 8,
    const OUT: usize = 4,
> = MapNotificationBearerServer<DualBearer<PACKET, BODY, ACTIONS, EVENTS, OUT>>;

/// An MNS server that accepts L2CAP connections only.
pub type MapNotificationL2capServer<
    const PACKET: usize = 512,
    const BODY: usize = 512,
    const ACTIONS: usize = 8,
    const EVENTS: usize = 8,
    const OUT: usize = 4,
> = MapNotificationBearerServer<ObexL2capTransport<PACKET, BODY, ACTIONS, EVENTS, OUT>>;

/// An MNS server that accepts RFCOMM connections only.
pub type MapNotificationRfcommServer<
    const PACKET: usize = 512,
    const BODY: usize = 512,
    const ACTIONS: usize = 8,
    const EVENTS: usize = 8,
    const OUT: usize = 4,
> = MapNotificationBearerServer<ObexRfcommTransport<PACKET, BODY, ACTIONS, EVENTS, OUT>>;

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> MapNotificationBearerServer<ObexL2capTransport<PACKET, BODY, ACTIONS, EVENTS, OUT>>
{
    /// Creates an MNS server that accepts L2CAP connections only.
    pub fn new(config: MapConfig) -> Result<Self, Error> {
        let mut obex = config.obex;
        obex.target = Some(MNS_TARGET);
        let core = ObexSession::new(ObexRole::Server, obex)?;
        let bearer = ObexL2capTransport::new_with_psm(
            ObexRole::Server,
            ObexL2capConfig {
                obex,
                security: config.security,
                params: config.l2cap_params,
            },
            config.mns_psm,
        )?;
        Ok(Self {
            core,
            bearer,
            error: None,
        })
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> MapNotificationBearerServer<ObexRfcommTransport<PACKET, BODY, ACTIONS, EVENTS, OUT>>
{
    /// Creates an MNS server that accepts RFCOMM connections only.
    pub fn new(config: MapConfig) -> Result<Self, Error> {
        let mut obex = config.obex;
        obex.target = Some(MNS_TARGET);
        let core = ObexSession::new(ObexRole::Server, obex)?;
        let bearer = ObexRfcommTransport::new(
            ObexRole::Server,
            ObexRfcommConfig {
                obex,
                security: config.security,
                server_channel: config.mns_rfcomm_server_channel,
            },
        )?;
        Ok(Self {
            core,
            bearer,
            error: None,
        })
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> MapNotificationBearerServer<DualBearer<PACKET, BODY, ACTIONS, EVENTS, OUT>>
{
    /// Creates an MNS server that accepts both L2CAP and RFCOMM connections.
    pub fn new(config: MapConfig) -> Result<Self, Error> {
        let mut obex = config.obex;
        obex.target = Some(MNS_TARGET);
        let core = ObexSession::new(ObexRole::Server, obex)?;
        let l2cap = ObexL2capTransport::new_with_psm(
            ObexRole::Server,
            ObexL2capConfig {
                obex,
                security: config.security,
                params: config.l2cap_params,
            },
            config.mns_psm,
        )?;
        let rfcomm = ObexRfcommTransport::new(
            ObexRole::Server,
            ObexRfcommConfig {
                obex,
                security: config.security,
                server_channel: config.mns_rfcomm_server_channel,
            },
        )?;
        Ok(Self {
            core,
            bearer: DualBearer::new(l2cap, rfcomm),
            error: None,
        })
    }
}

impl<B: ObexBearer> MapNotificationBearerServer<B> {
    /// Registers the OBEX L2CAP PSM with the server's L2CAP policy.
    ///
    /// This is a no-op for an RFCOMM-only server.
    pub fn register_psms(
        &self,
        stack: &mut impl bt_classic_core::HostOps,
        owner: OwnerId,
    ) -> Result<(), bt_core::Error> {
        self.bearer.register_psms(stack, owner)
    }

    /// Makes the server ready to accept inbound MNS connections.
    pub fn listen(&mut self, now: Instant) -> Result<(), Error> {
        self.bearer.listen(&mut self.core, now).map_err(Error::from)
    }

    /// Closes the active OBEX connection.
    pub fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
        self.bearer
            .disconnect(&mut self.core, now)
            .map_err(Error::from)
    }

    /// Returns the local L2CAP PSM, when this server uses L2CAP.
    #[must_use]
    pub fn l2cap_psm(&self) -> Option<u16> {
        self.bearer.l2cap_psm()
    }

    /// Returns the RFCOMM server channel, when this server uses RFCOMM.
    #[must_use]
    pub fn rfcomm_server_channel(&self) -> Option<ServerChannel> {
        self.bearer.rfcomm_server_channel()
    }

    /// Returns the active or configured OBEX bearer.
    #[must_use]
    pub fn bearer(&self) -> Option<Bearer> {
        self.bearer.bearer()
    }

    /// Returns the OBEX session state.
    #[must_use]
    pub fn state(&self) -> ObexState {
        self.bearer.state()
    }

    /// Returns whether the OBEX connection is established.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.bearer.is_connected(&self.core)
    }

    /// Returns the local L2CAP channel for the L2CAP bearer.
    #[must_use]
    pub fn channel(&self) -> Option<bt_classic_core::ChannelId> {
        self.bearer.channel()
    }

    /// Returns the local RFCOMM DLCI for the RFCOMM bearer.
    #[must_use]
    pub fn dlci(&self) -> Option<u8> {
        self.bearer.dlci()
    }

    /// Returns the peer's maximum OBEX packet length.
    #[must_use]
    pub fn peer_max_packet(&self) -> u16 {
        self.bearer.peer_max_packet(&self.core)
    }

    /// Returns the number of dropped events.
    #[must_use]
    pub fn events_dropped(&self) -> u32 {
        self.bearer.events_dropped(&self.core)
    }

    /// Returns the number of malformed packets observed.
    #[must_use]
    pub fn protocol_errors(&self) -> u32 {
        self.bearer.protocol_errors(&self.core)
    }

    /// Returns the ACL connection handle.
    #[must_use]
    pub fn handle(&self) -> Option<ConnHandle> {
        self.bearer.handle()
    }

    /// Returns the OBEX connection identifier.
    pub fn connection_id(&self) -> Option<u32> {
        self.bearer.connection_id(&self.core)
    }

    /// Handles a normalized core event.
    pub fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error> {
        self.bearer
            .handle_core_event(&mut self.core, now, event)
            .map_err(Error::from)
    }

    /// Consumes an RFCOMM event from the application's shared session.
    ///
    /// This is a no-op for an L2CAP-only server.
    pub fn handle_rfcomm_event(
        &mut self,
        now: Instant,
        event: &RfcommEvent<'_>,
    ) -> Result<(), Error> {
        self.bearer
            .handle_rfcomm_event(&mut self.core, now, event)
            .map_err(Error::from)
    }

    /// Advances time-based state.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.bearer.handle_timeout(&mut self.core, now);
    }

    /// Returns the next timer deadline.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.bearer.next_deadline(&self.core)
    }

    /// Returns the next action to apply.
    pub fn poll_action(&mut self) -> Option<ObexAction<'_>> {
        self.bearer.poll_action(&mut self.core)
    }

    /// Commits or retries the RFCOMM send most recently returned by
    /// [`Self::poll_action`].
    pub fn send_complete(&mut self, result: Result<(), bt_classic_rfcomm::Error>) {
        self.bearer.send_complete(&mut self.core, result);
    }

    /// Returns the next application event.
    pub fn poll_event(&mut self) -> Option<NotificationServerEvent<'_>> {
        if let Some(error) = self.error.take() {
            return Some(NotificationServerEvent::Error(error));
        }
        let event = self.bearer.poll_event(&mut self.core)?;
        Some(match event {
            ObexEvent::Connected {
                handle,
                connection_id,
                ..
            } => NotificationServerEvent::Connected {
                handle,
                connection_id,
            },
            ObexEvent::Request { handle, request } => {
                let (parameters, malformed_parameters) =
                    match request.headers.application_parameters {
                        Some(raw) => match ApplicationParameters::parse(raw.as_slice()) {
                            Ok(parameters) => (parameters, false),
                            Err(error) => {
                                self.error = Some(error);
                                (ApplicationParameters::new(), true)
                            }
                        },
                        None => (ApplicationParameters::new(), false),
                    };
                let object_type = request
                    .headers
                    .object_type
                    .as_ref()
                    .and_then(|object_type| ObjectType::from_obex_type(object_type.as_slice()));
                NotificationServerEvent::Request {
                    handle,
                    request: MapRequest {
                        operation: request.operation,
                        object_type,
                        name: request.headers.name,
                        parameters,
                        malformed_parameters,
                        connection_id: request.headers.connection_id,
                        length: request.headers.length,
                        srm: request.headers.srm == Some(1),
                        srmp: request.headers.srmp,
                    },
                }
            }
            ObexEvent::Data { handle, data, end } => {
                NotificationServerEvent::Data { handle, data, end }
            }
            ObexEvent::Complete { handle, response } => {
                NotificationServerEvent::Complete { handle, response }
            }
            ObexEvent::Response { handle, response } => NotificationServerEvent::Complete {
                handle,
                response: response.code,
            },
            ObexEvent::Disconnected { handle, reason } => {
                NotificationServerEvent::Disconnected { handle, reason }
            }
            ObexEvent::SecurityRequired {
                handle,
                requirements,
            } => NotificationServerEvent::SecurityRequired {
                handle,
                requirements,
            },
            ObexEvent::Error(error) => NotificationServerEvent::Error(error.into()),
        })
    }

    /// Answers a request with an explicit response header set.
    pub fn respond(&mut self, now: Instant, spec: ResponseSpec<'_>) -> Result<(), Error> {
        self.bearer
            .respond_with(&mut self.core, now, spec)
            .map_err(Error::from)
    }

    /// Acknowledges an event report.
    pub fn respond_event_report(&mut self, now: Instant, code: ResponseCode) -> Result<(), Error> {
        self.respond(now, ResponseSpec::new(code))
    }

    /// Answers the current request with an error and no object.
    pub fn respond_error(&mut self, now: Instant, code: ResponseCode) -> Result<(), Error> {
        self.respond(now, ResponseSpec::new(code))
    }
}

impl<B: ObexBearer> bt_classic_obex::ObexActionSource for MapNotificationBearerServer<B> {
    fn poll_obex_action(&mut self) -> Option<ObexAction<'_>> {
        MapNotificationBearerServer::poll_action(self)
    }

    fn obex_send_complete(&mut self, result: Result<(), bt_classic_rfcomm::Error>) {
        MapNotificationBearerServer::send_complete(self, result);
    }
}

impl<B: ObexBearer> CoreEventHandler for MapNotificationBearerServer<B> {
    type Error = Error;

    fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Self::Error> {
        MapNotificationBearerServer::handle_core_event(self, now, event)
    }
}

impl<B: ObexBearer> Registrar for MapNotificationBearerServer<B> {
    fn register<S: HostOps>(&self, stack: &mut S, owner: OwnerId) -> Result<(), Error> {
        self.bearer.register_psms(stack, owner)?;
        Ok(())
    }
}

impl<B: ObexBearer> Timeline for MapNotificationBearerServer<B> {
    fn handle_timeout(&mut self, now: Instant) {
        MapNotificationBearerServer::handle_timeout(self, now);
    }

    fn next_deadline(&self) -> Option<Instant> {
        MapNotificationBearerServer::next_deadline(self)
    }
}

impl<B: ObexBearer> Listening for MapNotificationBearerServer<B> {
    fn listen(&mut self, now: Instant) -> Result<(), Error> {
        MapNotificationBearerServer::listen(self, now)
    }

    fn is_listening(&self) -> bool {
        self.bearer.is_listening()
    }
}
