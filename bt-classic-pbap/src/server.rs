//! The sans-IO Phonebook Access server equipment (PSE) facade.
//!
//! A server accepts inbound OBEX connections over L2CAP, RFCOMM, or both,
//! validates the PBAP target UUID, and exposes PullPhoneBook,
//! PullvCardListing, PullvCardEntry, SETPATH, and ABORT requests to the
//! application. One facade has one active PBAP connection at a time and owns
//! exactly one OBEX session.
//!
//! Choose the bearer at construction with [`PbapL2capServer`],
//! [`PbapRfcommServer`], or [`PbapServer`]. The single-bearer aliases hold only
//! one transport, so use them when the peer's bearer is known.

use bt_classic_core::{
    ConnHandle, CoreEventHandler, Event, HostOps, Instant, Listening, OwnerId, Registrar, Timeline,
};
use bt_classic_obex::sdp::Bearer;
use bt_classic_obex::{
    DualBearer, ObexAction, ObexBearer, ObexEvent, ObexL2capConfig, ObexL2capTransport,
    ObexOperation, ObexRfcommConfig, ObexRfcommTransport, ObexRole, ObexSession, ObexState,
    ResponseCode, ResponseSpec,
};
use bt_classic_rfcomm::{RfcommEvent, ServerChannel};

use crate::Error;
use crate::params::ApplicationParameters;
use crate::profile::{ObjectType, PbapConfig, PbapRequest, ServerEvent, TARGET};

/// A sans-IO Phonebook Access server over one bearer.
///
/// Use the [`PbapL2capServer`], [`PbapRfcommServer`], or [`PbapServer`] aliases
/// rather than naming this type directly.
pub struct PbapBearerServer<B: ObexBearer> {
    core: B::Core,
    bearer: B,
    error: Option<Error>,
}

/// A PBAP server that accepts both L2CAP and RFCOMM connections.
///
/// The first bearer to connect wins. Both transports share the same OBEX
/// session; use [`PbapL2capServer`] or [`PbapRfcommServer`] when only one bearer
/// is needed.
pub type PbapServer<
    const PACKET: usize = 512,
    const BODY: usize = 512,
    const ACTIONS: usize = 8,
    const EVENTS: usize = 8,
    const OUT: usize = 4,
> = PbapBearerServer<DualBearer<PACKET, BODY, ACTIONS, EVENTS, OUT>>;

/// A PBAP server that accepts L2CAP connections only.
pub type PbapL2capServer<
    const PACKET: usize = 512,
    const BODY: usize = 512,
    const ACTIONS: usize = 8,
    const EVENTS: usize = 8,
    const OUT: usize = 4,
> = PbapBearerServer<ObexL2capTransport<PACKET, BODY, ACTIONS, EVENTS, OUT>>;

/// A PBAP server that accepts RFCOMM connections only.
pub type PbapRfcommServer<
    const PACKET: usize = 512,
    const BODY: usize = 512,
    const ACTIONS: usize = 8,
    const EVENTS: usize = 8,
    const OUT: usize = 4,
> = PbapBearerServer<ObexRfcommTransport<PACKET, BODY, ACTIONS, EVENTS, OUT>>;

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> PbapBearerServer<ObexL2capTransport<PACKET, BODY, ACTIONS, EVENTS, OUT>>
{
    /// Creates a PBAP server that accepts L2CAP connections only.
    pub fn new(config: PbapConfig) -> Result<Self, Error> {
        let mut obex = config.obex;
        obex.target = Some(TARGET);
        let core = ObexSession::new(ObexRole::Server, obex)?;
        let bearer = ObexL2capTransport::new(
            ObexRole::Server,
            ObexL2capConfig {
                obex,
                security: config.security,
                params: config.l2cap_params,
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
> PbapBearerServer<ObexRfcommTransport<PACKET, BODY, ACTIONS, EVENTS, OUT>>
{
    /// Creates a PBAP server that accepts RFCOMM connections only.
    pub fn new(config: PbapConfig) -> Result<Self, Error> {
        let mut obex = config.obex;
        obex.target = Some(TARGET);
        let core = ObexSession::new(ObexRole::Server, obex)?;
        let bearer = ObexRfcommTransport::new(
            ObexRole::Server,
            ObexRfcommConfig {
                obex,
                security: config.security,
                server_channel: config.rfcomm_server_channel,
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
> PbapBearerServer<DualBearer<PACKET, BODY, ACTIONS, EVENTS, OUT>>
{
    /// Creates a PBAP server that accepts both L2CAP and RFCOMM connections.
    pub fn new(config: PbapConfig) -> Result<Self, Error> {
        let mut obex = config.obex;
        obex.target = Some(TARGET);
        let core = ObexSession::new(ObexRole::Server, obex)?;
        let l2cap = ObexL2capTransport::new(
            ObexRole::Server,
            ObexL2capConfig {
                obex,
                security: config.security,
                params: config.l2cap_params,
            },
        )?;
        let rfcomm = ObexRfcommTransport::new(
            ObexRole::Server,
            ObexRfcommConfig {
                obex,
                security: config.security,
                server_channel: config.rfcomm_server_channel,
            },
        )?;
        Ok(Self {
            core,
            bearer: DualBearer::new(l2cap, rfcomm),
            error: None,
        })
    }
}

impl<B: ObexBearer> PbapBearerServer<B> {
    /// Registers the OBEX L2CAP PSM with the server's L2CAP policy.
    ///
    /// This is a no-op for an RFCOMM-only server.
    pub fn register_psms(
        &self,
        stack: &mut impl bt_classic_core::HostOps,
        owner: OwnerId,
    ) -> Result<(), bt_classic_core::Error> {
        self.bearer.register_psms(stack, owner)
    }

    /// Makes the server ready to accept inbound OBEX connections.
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

    /// Returns the ACL connection handle.
    #[must_use]
    pub fn handle(&self) -> Option<ConnHandle> {
        self.bearer.handle()
    }

    /// Returns the OBEX connection identifier.
    pub fn connection_id(&self) -> Option<u32> {
        self.bearer.connection_id(&self.core)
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
    pub fn poll_event(&mut self) -> Option<ServerEvent<'_>> {
        if let Some(error) = self.error.take() {
            return Some(ServerEvent::Error(error));
        }
        let event = self.bearer.poll_event(&mut self.core)?;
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
                    request: PbapRequest {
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
        self.bearer
            .respond_with(&mut self.core, now, spec)
            .map_err(Error::from)
    }

    /// Answers a PullPhoneBook request.
    pub fn respond_phonebook(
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
            ObjectType::Phonebook,
            Some(length),
            None,
            body,
            end_of_body,
        )
    }

    /// Answers a PullvCardListing request.
    pub fn respond_listing(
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
            ObjectType::VCardListing,
            Some(length),
            Some(parameters),
            body,
            end_of_body,
        )
    }

    /// Answers a PullvCardEntry request.
    pub fn respond_vcard(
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
            ObjectType::VCard,
            Some(length),
            None,
            body,
            end_of_body,
        )
    }

    /// Answers a size-only request with the entry count.
    pub fn respond_size(
        &mut self,
        now: Instant,
        object: ObjectType,
        size: u16,
    ) -> Result<(), Error> {
        let parameters = ApplicationParameters {
            phonebook_size: Some(size),
            ..ApplicationParameters::new()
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
            ObexOperation::Get { .. } | ObexOperation::SetPath { .. } | ObexOperation::Abort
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

impl<B: ObexBearer> bt_classic_obex::ObexActionSource for PbapBearerServer<B> {
    fn poll_obex_action(&mut self) -> Option<ObexAction<'_>> {
        PbapBearerServer::poll_action(self)
    }

    fn obex_send_complete(&mut self, result: Result<(), bt_classic_rfcomm::Error>) {
        PbapBearerServer::send_complete(self, result);
    }
}

impl<B: ObexBearer> CoreEventHandler for PbapBearerServer<B> {
    type Error = Error;

    fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Self::Error> {
        PbapBearerServer::handle_core_event(self, now, event)
    }
}

impl<B: ObexBearer> Registrar for PbapBearerServer<B> {
    fn register<S: HostOps>(&self, stack: &mut S, owner: OwnerId) -> Result<(), Error> {
        self.bearer.register_psms(stack, owner)?;
        Ok(())
    }
}

impl<B: ObexBearer> Timeline for PbapBearerServer<B> {
    fn handle_timeout(&mut self, now: Instant) {
        PbapBearerServer::handle_timeout(self, now);
    }

    fn next_deadline(&self) -> Option<Instant> {
        PbapBearerServer::next_deadline(self)
    }
}

impl<B: ObexBearer> Listening for PbapBearerServer<B> {
    fn listen(&mut self, now: Instant) -> Result<(), Error> {
        PbapBearerServer::listen(self, now)
    }

    fn is_listening(&self) -> bool {
        self.bearer.is_listening()
    }
}
