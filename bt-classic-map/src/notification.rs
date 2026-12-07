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
    ConnHandle, CoreEventHandler, Event, HostOps, Instant, L2capAction, L2capEvent, LinkEvent,
    Listening, OwnerId, Registrar, SdpEvent, Timeline, sdp::SDP_PSM,
};
use bt_classic_obex::sdp::{Bearer, BearerPreference};
use bt_classic_obex::{
    ObexAction, ObexEvent, ObexL2cap, ObexL2capConfig, ObexRfcomm, ObexRfcommConfig, PutRequest,
    ResponseCode, ResponseSpec,
};
use bt_classic_rfcomm::{RfcommEvent, ServerChannel};

use crate::Error;
use crate::params::ApplicationParameters;
use crate::profile::{MNS, MNS_TARGET, MapConfig, MapRequest, ObjectType};
use crate::sdp::{self, Discovery, SdpAction};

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
        reason: bt_classic_core::Status,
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
        reason: bt_classic_core::Status,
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
    l2cap: ObexL2cap<PACKET, BODY, ACTIONS, EVENTS, OUT>,
    rfcomm: ObexRfcomm<PACKET, BODY, ACTIONS, EVENTS, OUT>,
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
        let l2cap = ObexL2cap::new_with_psm(
            bt_classic_obex::ObexRole::Client,
            ObexL2capConfig {
                obex,
                security: config.security,
                params: config.l2cap_params,
                discovery_uuid: MNS,
                sdp_max_bytes: config.sdp_max_bytes,
            },
            config.mns_psm,
        )?;
        let rfcomm = ObexRfcomm::new(
            bt_classic_obex::ObexRole::Client,
            ObexRfcommConfig {
                obex,
                security: config.security,
                server_channel: config.mns_rfcomm_server_channel,
                discovery_uuid: MNS,
                sdp_max_bytes: config.sdp_max_bytes,
                preference: config.preference,
            },
        )?;
        Ok(Self {
            l2cap,
            rfcomm,
            discovery: sdp::mns_discovery(),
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
        match self.bearer {
            Some(Bearer::L2cap { .. }) => self.l2cap.connection_id(),
            Some(Bearer::Rfcomm { .. }) => self.rfcomm.connection_id(),
            None => None,
        }
    }

    /// Returns whether the OBEX connection is established.
    #[must_use]
    pub const fn is_connected(&self) -> bool {
        match self.bearer {
            Some(Bearer::L2cap { .. }) => self.l2cap.is_connected(),
            Some(Bearer::Rfcomm { .. }) => self.rfcomm.is_connected(),
            None => false,
        }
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
        match self.bearer {
            Some(Bearer::L2cap { .. }) => self.l2cap.peer_max_packet(),
            Some(Bearer::Rfcomm { .. }) => self.rfcomm.peer_max_packet(),
            None => 0,
        }
    }

    /// Returns the number of dropped events.
    #[must_use]
    pub const fn events_dropped(&self) -> u32 {
        self.l2cap
            .events_dropped()
            .saturating_add(self.rfcomm.events_dropped())
    }

    /// Returns the number of malformed packets observed.
    #[must_use]
    pub const fn protocol_errors(&self) -> u32 {
        self.l2cap
            .protocol_errors()
            .saturating_add(self.rfcomm.protocol_errors())
    }

    /// Registers the OBEX L2CAP PSM with the client's L2CAP bearer policy.
    pub fn register_psms(
        &self,
        stack: &mut impl bt_classic_core::HostOps,
        owner: OwnerId,
    ) -> Result<(), bt_classic_core::Error> {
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
        self.l2cap.connect_direct(now, handle, psm)?;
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
        self.rfcomm.connect_channel(now, handle, server_channel)?;
        Ok(())
    }

    /// Closes the MNS connection.
    pub fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        match self.bearer {
            Some(Bearer::L2cap { .. }) => self.l2cap.disconnect(now)?,
            Some(Bearer::Rfcomm { .. }) => self.rfcomm.disconnect(now)?,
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
            Some(Bearer::L2cap { .. }) => self.l2cap.put_with(now, request)?,
            Some(Bearer::Rfcomm { .. }) => self.rfcomm.put_with(now, request)?,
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
                self.l2cap.put(now, None, None, None, body, end_of_body)?
            }
            Some(Bearer::Rfcomm { .. }) => {
                self.rfcomm.put(now, None, None, None, body, end_of_body)?
            }
            None => return Err(Error::UnexpectedState),
        }
        Ok(())
    }

    /// Aborts the active event report.
    pub fn abort(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        match self.bearer {
            Some(Bearer::L2cap { .. }) => self.l2cap.abort(now)?,
            Some(Bearer::Rfcomm { .. }) => self.rfcomm.abort(now)?,
            None => return Err(Error::UnexpectedState),
        }
        Ok(())
    }

    /// Handles a normalized core event.
    pub fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error> {
        self.now = now;
        self.l2cap.handle_core_event(now, event)?;
        self.rfcomm.handle_core_event(now, event)?;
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
                L2capEvent::Closed { cid, .. }
                    if self.discovery.on_channel_closed(cid).is_err() =>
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
            .handle_rfcomm_event(now, event)
            .map_err(Error::from)
    }

    /// Advances time-based state.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.now = now;
        self.l2cap.handle_timeout(now);
        self.rfcomm.handle_timeout(now);
    }

    /// Returns the next timer deadline.
    pub fn next_deadline(&self) -> Option<Instant> {
        match (self.l2cap.next_deadline(), self.rfcomm.next_deadline()) {
            (Some(a), Some(b)) => Some(if Instant::reached(b, a) { b } else { a }),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    /// Returns the next action to apply.
    pub fn poll_action(&mut self) -> Option<ObexAction<'_>> {
        if let Some(action) = self.discovery.pop_action() {
            return Some(ObexAction::L2cap(match action {
                SdpAction::Connect(handle) => L2capAction::SdpConnect { handle },
                SdpAction::Search(handle) => L2capAction::SdpSearch {
                    handle,
                    pattern: self.discovery.pattern(),
                    attributes: self.discovery.attributes(),
                    max_bytes: self.l2cap.config().sdp_max_bytes,
                },
                SdpAction::Continue(handle) => L2capAction::SdpContinue { handle },
                SdpAction::Disconnect(handle) => L2capAction::SdpDisconnect { handle },
            }));
        }
        match self.bearer {
            Some(Bearer::L2cap { .. }) => self.l2cap.poll_action().map(ObexAction::L2cap),
            Some(Bearer::Rfcomm { .. }) => self.rfcomm.poll_action(),
            None => None,
        }
    }

    /// Commits or retries the RFCOMM send most recently returned by
    /// [`Self::poll_action`].
    pub fn send_complete(&mut self, result: Result<(), bt_classic_rfcomm::Error>) {
        self.rfcomm.send_complete(result);
    }

    /// Returns the next application event.
    pub fn poll_event(&mut self) -> Option<NotificationClientEvent<'_>> {
        if let Some(error) = self.error.take() {
            return Some(NotificationClientEvent::Error(error));
        }
        let event = match self.bearer {
            Some(Bearer::L2cap { .. }) => self.l2cap.poll_event()?,
            Some(Bearer::Rfcomm { .. }) => self.rfcomm.poll_event()?,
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
                if !self.discovery.is_active() {
                    return Ok(());
                }
                let result = self.discovery.on_complete(handle).map_err(Error::from);
                match result {
                    Ok(info) => match info.bearer {
                        Some(Bearer::L2cap { psm }) => {
                            self.bearer = Some(Bearer::L2cap { psm });
                            self.l2cap.connect_direct(self.now, handle, psm)?;
                        }
                        Some(Bearer::Rfcomm { server_channel }) => {
                            self.bearer = Some(Bearer::Rfcomm { server_channel });
                            self.rfcomm
                                .connect_channel(self.now, handle, server_channel)?;
                        }
                        None => {
                            self.set_error(Error::NotFound);
                        }
                    },
                    Err(error) => self.set_error(error),
                }
            }
            SdpEvent::Error { handle, error } => {
                if self.discovery.is_active() {
                    let _ = self.discovery.on_error(handle, error);
                    self.set_error(Error::Sdp(error));
                }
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

/// A sans-IO MNS server used by an MCE to receive event reports.
pub struct MapNotificationServer<
    const PACKET: usize = 512,
    const BODY: usize = 512,
    const ACTIONS: usize = 8,
    const EVENTS: usize = 8,
    const OUT: usize = 4,
> {
    l2cap: ObexL2cap<PACKET, BODY, ACTIONS, EVENTS, OUT>,
    rfcomm: ObexRfcomm<PACKET, BODY, ACTIONS, EVENTS, OUT>,
    active: Option<Bearer>,
    error: Option<Error>,
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> bt_classic_obex::ObexActionSource for MapNotificationServer<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    fn poll_obex_action(&mut self) -> Option<ObexAction<'_>> {
        MapNotificationServer::poll_action(self)
    }

    fn obex_send_complete(&mut self, result: Result<(), bt_classic_rfcomm::Error>) {
        MapNotificationServer::send_complete(self, result);
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> MapNotificationServer<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    /// Creates an MNS server.
    pub fn new(config: MapConfig) -> Result<Self, Error> {
        let mut obex = config.obex;
        obex.target = Some(MNS_TARGET);
        let l2cap = ObexL2cap::new_with_psm(
            bt_classic_obex::ObexRole::Server,
            ObexL2capConfig {
                obex,
                security: config.security,
                params: config.l2cap_params,
                discovery_uuid: MNS,
                sdp_max_bytes: config.sdp_max_bytes,
            },
            config.mns_psm,
        )?;
        let rfcomm = ObexRfcomm::new(
            bt_classic_obex::ObexRole::Server,
            ObexRfcommConfig {
                obex,
                security: config.security,
                server_channel: config.mns_rfcomm_server_channel,
                discovery_uuid: MNS,
                sdp_max_bytes: config.sdp_max_bytes,
                preference: config.preference,
            },
        )?;
        Ok(Self {
            l2cap,
            rfcomm,
            active: None,
            error: None,
        })
    }

    /// Registers the OBEX L2CAP PSM with the server's L2CAP policy.
    pub fn register_psms(
        &self,
        stack: &mut impl bt_classic_core::HostOps,
        owner: OwnerId,
    ) -> Result<(), bt_classic_core::Error> {
        self.l2cap.register_psms(stack, owner)
    }

    /// Makes the server ready to accept inbound MNS connections.
    pub fn listen(&mut self, now: Instant) -> Result<(), Error> {
        self.l2cap.listen(now)?;
        self.rfcomm.listen(now)?;
        Ok(())
    }

    /// Closes the active OBEX connection.
    pub fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
        match self.active {
            Some(Bearer::L2cap { .. }) => self.l2cap.disconnect(now)?,
            Some(Bearer::Rfcomm { .. }) => self.rfcomm.disconnect(now)?,
            None => {
                self.l2cap.disconnect(now)?;
                self.rfcomm.disconnect(now)?;
            }
        }
        Ok(())
    }

    /// Returns the local L2CAP PSM used for inbound OBEX channels.
    #[must_use]
    pub const fn l2cap_psm(&self) -> u16 {
        self.l2cap.psm()
    }

    /// Returns the RFCOMM server channel used for inbound OBEX DLCs.
    #[must_use]
    pub const fn rfcomm_server_channel(&self) -> ServerChannel {
        self.rfcomm.config().server_channel
    }

    /// Returns the active OBEX bearer.
    #[must_use]
    pub const fn bearer(&self) -> Option<Bearer> {
        self.active
    }

    /// Returns the OBEX session state.
    #[must_use]
    pub fn state(&self) -> bt_classic_obex::ObexState {
        match self.active {
            Some(Bearer::L2cap { .. }) => self.l2cap.state(),
            Some(Bearer::Rfcomm { .. }) => self.rfcomm.state(),
            None => {
                if self.l2cap.state() == bt_classic_obex::ObexState::Listening
                    || self.rfcomm.state() == bt_classic_obex::ObexState::Listening
                {
                    bt_classic_obex::ObexState::Listening
                } else {
                    self.l2cap.state()
                }
            }
        }
    }

    /// Returns whether the OBEX connection is established.
    #[must_use]
    pub const fn is_connected(&self) -> bool {
        match self.active {
            Some(Bearer::L2cap { .. }) => self.l2cap.is_connected(),
            Some(Bearer::Rfcomm { .. }) => self.rfcomm.is_connected(),
            None => false,
        }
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
        match self.active {
            Some(Bearer::L2cap { .. }) => self.l2cap.peer_max_packet(),
            Some(Bearer::Rfcomm { .. }) => self.rfcomm.peer_max_packet(),
            None => 0,
        }
    }

    /// Returns the number of dropped events.
    #[must_use]
    pub const fn events_dropped(&self) -> u32 {
        self.l2cap
            .events_dropped()
            .saturating_add(self.rfcomm.events_dropped())
    }

    /// Returns the number of malformed packets observed.
    #[must_use]
    pub const fn protocol_errors(&self) -> u32 {
        self.l2cap
            .protocol_errors()
            .saturating_add(self.rfcomm.protocol_errors())
    }

    /// Returns the ACL connection handle.
    #[must_use]
    pub fn handle(&self) -> Option<ConnHandle> {
        match self.active {
            Some(Bearer::L2cap { .. }) => self.l2cap.handle(),
            Some(Bearer::Rfcomm { .. }) => self.rfcomm.handle(),
            None => self.l2cap.handle().or(self.rfcomm.handle()),
        }
    }

    /// Returns the OBEX connection identifier.
    pub fn connection_id(&self) -> Option<u32> {
        match self.active {
            Some(Bearer::L2cap { .. }) => self.l2cap.connection_id(),
            Some(Bearer::Rfcomm { .. }) => self.rfcomm.connection_id(),
            None => None,
        }
    }

    /// Handles a normalized core event.
    pub fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error> {
        if !matches!(self.active, Some(Bearer::Rfcomm { .. })) || event.link().is_some() {
            self.l2cap.handle_core_event(now, event)?;
        }
        if !matches!(self.active, Some(Bearer::L2cap { .. })) || event.link().is_some() {
            self.rfcomm.handle_core_event(now, event)?;
        }
        Ok(())
    }

    /// Consumes an RFCOMM event from the application's shared session.
    pub fn handle_rfcomm_event(
        &mut self,
        now: Instant,
        event: &RfcommEvent<'_>,
    ) -> Result<(), Error> {
        if matches!(self.active, Some(Bearer::L2cap { .. })) {
            if let RfcommEvent::Incoming { dlci, .. } = event {
                self.rfcomm.reject_dlci(*dlci)?;
            }
            return Ok(());
        }
        self.rfcomm
            .handle_rfcomm_event(now, event)
            .map_err(Error::from)
    }

    /// Advances time-based state.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.l2cap.handle_timeout(now);
        self.rfcomm.handle_timeout(now);
    }

    /// Returns the next timer deadline.
    pub fn next_deadline(&self) -> Option<Instant> {
        match (self.l2cap.next_deadline(), self.rfcomm.next_deadline()) {
            (Some(a), Some(b)) => Some(if Instant::reached(b, a) { b } else { a }),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        }
    }

    /// Returns the next action to apply.
    pub fn poll_action(&mut self) -> Option<ObexAction<'_>> {
        match self.active {
            Some(Bearer::L2cap { .. }) => return self.l2cap.poll_action().map(ObexAction::L2cap),
            Some(Bearer::Rfcomm { .. }) => return self.rfcomm.poll_action(),
            None => {}
        }
        if let Some(action) = self.l2cap.poll_action() {
            return Some(ObexAction::L2cap(action));
        }
        self.rfcomm.poll_action()
    }

    /// Commits or retries the RFCOMM send most recently returned by
    /// [`Self::poll_action`].
    pub fn send_complete(&mut self, result: Result<(), bt_classic_rfcomm::Error>) {
        self.rfcomm.send_complete(result);
    }

    /// Returns the next application event.
    pub fn poll_event(&mut self) -> Option<NotificationServerEvent<'_>> {
        if let Some(error) = self.error.take() {
            return Some(NotificationServerEvent::Error(error));
        }
        #[derive(Clone, Copy)]
        enum Source {
            L2cap,
            Rfcomm,
        }
        let server_channel = self.rfcomm.config().server_channel;
        let source = match self.active {
            Some(Bearer::L2cap { .. }) => Source::L2cap,
            Some(Bearer::Rfcomm { .. }) => Source::Rfcomm,
            None if self.l2cap.is_connected() => Source::L2cap,
            None if self.rfcomm.is_connected() => Source::Rfcomm,
            None if self.l2cap.has_event() => Source::L2cap,
            None if self.rfcomm.has_event() => Source::Rfcomm,
            None => return None,
        };
        let l2cap_psm = self.l2cap.psm();
        let event = match source {
            Source::L2cap => self.l2cap.poll_event()?,
            Source::Rfcomm => self.rfcomm.poll_event()?,
        };
        if matches!(event, ObexEvent::Connected { .. }) {
            self.active = Some(match source {
                Source::L2cap => Bearer::L2cap { psm: l2cap_psm },
                Source::Rfcomm => Bearer::Rfcomm { server_channel },
            });
        }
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
                self.active = None;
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
        match self.active {
            Some(Bearer::L2cap { .. }) => self.l2cap.respond_with(now, spec)?,
            Some(Bearer::Rfcomm { .. }) => self.rfcomm.respond_with(now, spec)?,
            None => return Err(Error::UnexpectedState),
        }
        Ok(())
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
        Registrar::register(&self.l2cap, stack, owner)?;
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

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> CoreEventHandler for MapNotificationServer<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    type Error = Error;

    fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Self::Error> {
        MapNotificationServer::handle_core_event(self, now, event)
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> Registrar for MapNotificationServer<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    fn register<S: HostOps>(&self, stack: &mut S, owner: OwnerId) -> Result<(), Error> {
        Registrar::register(&self.l2cap, stack, owner)?;
        Ok(())
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> Timeline for MapNotificationServer<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    fn handle_timeout(&mut self, now: Instant) {
        MapNotificationServer::handle_timeout(self, now);
    }

    fn next_deadline(&self) -> Option<Instant> {
        MapNotificationServer::next_deadline(self)
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> Listening for MapNotificationServer<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    fn listen(&mut self, now: Instant) -> Result<(), Error> {
        MapNotificationServer::listen(self, now)
    }

    fn is_listening(&self) -> bool {
        self.l2cap.is_listening()
    }
}
