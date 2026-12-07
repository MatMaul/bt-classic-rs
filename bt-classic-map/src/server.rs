//! The sans-IO MAP Message Server Equipment (MSE) MAS facade.
//!
//! A server accepts inbound OBEX connections over either L2CAP or RFCOMM,
//! validates the MAS target UUID, and exposes folder navigation, listings,
//! message downloads, uploads, status changes, notification registration, and
//! notification filters to the application. One facade has one active MAS
//! connection at a time; if an L2CAP session is already active, RFCOMM attempts
//! are ignored.

use bt_classic_core::{
    ConnHandle, CoreEventHandler, Event, HostOps, Instant, Listening, OwnerId, Registrar, Timeline,
};
use bt_classic_obex::sdp::Bearer;
use bt_classic_obex::{
    ObexAction, ObexEvent, ObexL2cap, ObexL2capConfig, ObexOperation, ObexRfcomm, ObexRfcommConfig,
    ResponseCode, ResponseSpec,
};
use bt_classic_rfcomm::{RfcommEvent, ServerChannel};

use crate::Error;
use crate::params::ApplicationParameters;
use crate::profile::{MAS, MAS_TARGET, MapConfig, MapRequest, ObjectType, ServerEvent};

/// A sans-IO MAP MAS server.
///
/// `PACKET`, `BODY`, `ACTIONS`, `EVENTS`, and `OUT` are the corresponding OBEX
/// core and adapter capacities.
pub struct MapServer<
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
> bt_classic_obex::ObexActionSource for MapServer<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    fn poll_obex_action(&mut self) -> Option<ObexAction<'_>> {
        MapServer::poll_action(self)
    }

    fn obex_send_complete(&mut self, result: Result<(), bt_classic_rfcomm::Error>) {
        MapServer::send_complete(self, result);
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> MapServer<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    /// Creates a MAP MAS server.
    pub fn new(config: MapConfig) -> Result<Self, Error> {
        let mut obex = config.obex;
        obex.target = Some(MAS_TARGET);
        let l2cap = ObexL2cap::new_with_psm(
            bt_classic_obex::ObexRole::Server,
            ObexL2capConfig {
                obex,
                security: config.security,
                params: config.l2cap_params,
                discovery_uuid: MAS,
                sdp_max_bytes: config.sdp_max_bytes,
            },
            config.mas_psm,
        )?;
        let rfcomm = ObexRfcomm::new(
            bt_classic_obex::ObexRole::Server,
            ObexRfcommConfig {
                obex,
                security: config.security,
                server_channel: config.mas_rfcomm_server_channel,
                discovery_uuid: MAS,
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
    ///
    /// A server using RFCOMM also registers the RFCOMM PSM on the shared
    /// `RfcommSession` owned by the application.
    pub fn register_psms(
        &self,
        stack: &mut impl bt_classic_core::HostOps,
        owner: OwnerId,
    ) -> Result<(), bt_classic_core::Error> {
        self.l2cap.register_psms(stack, owner)
    }

    /// Makes the server ready to accept inbound OBEX connections on both
    /// bearers.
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

    /// Handles a normalized core event.
    pub fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error> {
        // Link events go to both adapters so whichever bearer arrives first
        // sees the correct link state. Once a bearer is active, L2CAP events
        // are hidden from RFCOMM and vice versa.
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
    pub fn poll_event(&mut self) -> Option<ServerEvent<'_>> {
        if let Some(error) = self.error.take() {
            return Some(ServerEvent::Error(error));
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
            } => ServerEvent::Connected {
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
                ServerEvent::Request {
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
            ObexEvent::Data { handle, data, end } => ServerEvent::Data { handle, data, end },
            ObexEvent::Complete { handle, response } => ServerEvent::Complete { handle, response },
            ObexEvent::Response { handle, response } => ServerEvent::Complete {
                handle,
                response: response.code,
            },
            ObexEvent::Disconnected { handle, reason } => {
                self.active = None;
                ServerEvent::Disconnected { handle, reason }
            }
            ObexEvent::SecurityRequired {
                handle,
                requirements,
            } => ServerEvent::SecurityRequired {
                handle,
                requirements,
            },
            ObexEvent::Error(error) => ServerEvent::Error(error.into()),
        })
    }

    /// Answers the current request with an explicit response header set.
    pub fn respond(&mut self, now: Instant, spec: ResponseSpec<'_>) -> Result<(), Error> {
        match self.active {
            Some(Bearer::L2cap { .. }) => self.l2cap.respond_with(now, spec)?,
            Some(Bearer::Rfcomm { .. }) => self.rfcomm.respond_with(now, spec)?,
            None => return Err(Error::UnexpectedState),
        }
        Ok(())
    }

    /// Answers a folder-listing request.
    pub fn respond_folder_listing(
        &mut self,
        now: Instant,
        code: ResponseCode,
        length: u32,
        body: &[u8],
        end_of_body: bool,
    ) -> Result<(), Error> {
        self.respond_object(
            now,
            code,
            ObjectType::FolderListing,
            Some(length),
            None,
            body,
            end_of_body,
        )
    }

    /// Answers a message-listing request.
    pub fn respond_message_listing(
        &mut self,
        now: Instant,
        code: ResponseCode,
        length: u32,
        parameters: &ApplicationParameters,
        body: &[u8],
        end_of_body: bool,
    ) -> Result<(), Error> {
        self.respond_object(
            now,
            code,
            ObjectType::MessageListing,
            Some(length),
            Some(parameters),
            body,
            end_of_body,
        )
    }

    /// Alias for [`Self::respond_message_listing`].
    pub fn respond_listing(
        &mut self,
        now: Instant,
        code: ResponseCode,
        length: u32,
        parameters: &ApplicationParameters,
        body: &[u8],
        end_of_body: bool,
    ) -> Result<(), Error> {
        self.respond_message_listing(now, code, length, parameters, body, end_of_body)
    }

    /// Answers a message download request.
    pub fn respond_message(
        &mut self,
        now: Instant,
        code: ResponseCode,
        length: u32,
        body: &[u8],
        end_of_body: bool,
    ) -> Result<(), Error> {
        self.respond_object(
            now,
            code,
            ObjectType::Message,
            Some(length),
            None,
            body,
            end_of_body,
        )
    }

    /// Answers a listing-size query with `size` in the matching parameter.
    pub fn respond_size(
        &mut self,
        now: Instant,
        object: ObjectType,
        size: u16,
    ) -> Result<(), Error> {
        let parameters = match object {
            ObjectType::FolderListing => ApplicationParameters {
                folder_listing_size: Some(size),
                ..ApplicationParameters::new()
            },
            _ => ApplicationParameters {
                messages_listing_size: Some(size),
                ..ApplicationParameters::new()
            },
        };
        self.respond_object(
            now,
            ResponseCode::Success,
            object,
            None,
            Some(&parameters),
            &[],
            false,
        )
    }

    /// Answers a request with application parameters and no body.
    pub fn respond_parameters(
        &mut self,
        now: Instant,
        code: ResponseCode,
        object: ObjectType,
        parameters: &ApplicationParameters,
    ) -> Result<(), Error> {
        self.respond_object(now, code, object, None, Some(parameters), &[], false)
    }

    /// Answers a successful `PUT` or `SETPATH` with no body.
    pub fn respond_success(&mut self, now: Instant) -> Result<(), Error> {
        self.respond_error(now, ResponseCode::Success)
    }

    /// Answers the current request with an error and no object.
    pub fn respond_error(&mut self, now: Instant, code: ResponseCode) -> Result<(), Error> {
        self.respond(now, ResponseSpec::new(code))
    }

    /// Returns whether `operation` is a request this server expects the
    /// application to answer.
    #[must_use]
    pub const fn is_supported_request(operation: ObexOperation) -> bool {
        matches!(
            operation,
            ObexOperation::Get { .. }
                | ObexOperation::Put { .. }
                | ObexOperation::SetPath { .. }
                | ObexOperation::Abort
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn respond_object(
        &mut self,
        now: Instant,
        code: ResponseCode,
        object: ObjectType,
        length: Option<u32>,
        parameters: Option<&ApplicationParameters>,
        body: &[u8],
        end_of_body: bool,
    ) -> Result<(), Error> {
        let mut encoded = [0u8; bt_classic_obex::MAX_APPLICATION_PARAMETERS];
        let parameter_length = match parameters {
            Some(parameters) => parameters.encode(&mut encoded)?,
            None => 0,
        };
        self.respond(
            now,
            ResponseSpec {
                code,
                name: None,
                object_type: Some(object.as_bytes()),
                length,
                application_parameters: (parameter_length != 0)
                    .then_some(&encoded[..parameter_length]),
                body,
                end_of_body,
            },
        )
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> CoreEventHandler for MapServer<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    type Error = Error;

    fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Self::Error> {
        MapServer::handle_core_event(self, now, event)
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> Registrar for MapServer<PACKET, BODY, ACTIONS, EVENTS, OUT>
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
> Timeline for MapServer<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    fn handle_timeout(&mut self, now: Instant) {
        MapServer::handle_timeout(self, now);
    }

    fn next_deadline(&self) -> Option<Instant> {
        MapServer::next_deadline(self)
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> Listening for MapServer<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    fn listen(&mut self, now: Instant) -> Result<(), Error> {
        MapServer::listen(self, now)
    }

    fn is_listening(&self) -> bool {
        self.l2cap.is_listening()
    }
}
