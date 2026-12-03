//! The sans-IO Phonebook Access server equipment (PSE) facade.
//!
//! A server accepts inbound OBEX channels, validates the PBAP target UUID, and
//! exposes PullPhoneBook, PullvCardListing, PullvCardEntry, SETPATH, and ABORT
//! requests to the application. The application owns phonebook storage and
//! answers each request with the typed `respond_*` helpers.

use bt_classic_core::{ActionSource, ConnHandle, Event, Instant, L2capAction};
use bt_classic_obex::{
    ObexConfig, ObexEvent, ObexOperation, ObexRole, ObexSession, ResponseCode, ResponseSpec,
};

use crate::Error;
use crate::params::ApplicationParameters;
use crate::profile::{ObjectType, PSE, PbapRequest, ServerEvent, TARGET};

/// A sans-IO Phonebook Access server.
///
/// `PACKET`, `BODY`, `ACTIONS`, `EVENTS`, and `OUT` are the corresponding
/// [`ObexSession`] capacities.
pub struct PbapServer<
    const PACKET: usize = 512,
    const BODY: usize = 512,
    const ACTIONS: usize = 8,
    const EVENTS: usize = 8,
    const OUT: usize = 2,
> {
    session: ObexSession<PACKET, BODY, ACTIONS, EVENTS, OUT>,
    error: Option<Error>,
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> ActionSource for PbapServer<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    type Action<'a>
        = L2capAction<'a>
    where
        Self: 'a;

    fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        PbapServer::poll_action(self)
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> PbapServer<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    /// Creates a PBAP server.
    ///
    /// The supplied [`ObexConfig`] is adjusted to require the PBAP OBEX target
    /// UUID on inbound `CONNECT` requests.
    pub fn new(mut config: ObexConfig) -> Result<Self, Error> {
        config.target = Some(TARGET);
        config.discovery_uuid = PSE;
        Ok(Self {
            session: ObexSession::new(ObexRole::Server, config)?,
            error: None,
        })
    }

    /// Registers the OBEX PSM with the server's channel policy.
    pub fn register_psms(
        &self,
        stack: &mut impl bt_classic_core::StackOps,
    ) -> Result<(), bt_classic_core::Error> {
        self.session.register_psms(stack)
    }

    /// Makes the server ready to accept inbound OBEX channels.
    pub fn listen(&mut self, now: Instant) -> Result<(), Error> {
        self.session.listen(now)?;
        Ok(())
    }

    /// Closes the OBEX connection.
    pub fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
        self.session.disconnect(now)?;
        Ok(())
    }

    /// Returns the OBEX session state.
    #[must_use]
    pub const fn state(&self) -> bt_classic_obex::ObexState {
        self.session.state()
    }

    /// Returns whether the OBEX connection is established.
    #[must_use]
    pub const fn is_connected(&self) -> bool {
        self.session.is_connected()
    }

    /// Returns the ACL connection handle.
    #[must_use]
    pub const fn handle(&self) -> Option<ConnHandle> {
        self.session.handle()
    }

    /// Returns the OBEX connection identifier.
    pub fn connection_id(&self) -> Option<u32> {
        self.session.connection_id()
    }

    /// Returns the local L2CAP channel.
    #[must_use]
    pub const fn channel(&self) -> Option<bt_classic_core::ChannelId> {
        self.session.channel()
    }

    /// Returns the peer's maximum OBEX packet length.
    #[must_use]
    pub const fn peer_max_packet(&self) -> u16 {
        self.session.peer_max_packet()
    }

    /// Returns the number of dropped events.
    #[must_use]
    pub const fn events_dropped(&self) -> u32 {
        self.session.events_dropped()
    }

    /// Returns the number of malformed packets observed.
    #[must_use]
    pub const fn protocol_errors(&self) -> u32 {
        self.session.protocol_errors()
    }

    /// Handles a normalized core event.
    pub fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error> {
        self.session.handle_core_event(now, event)?;
        Ok(())
    }

    /// Advances time-based state.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.session.handle_timeout(now);
    }

    /// Returns the next timer deadline.
    #[must_use]
    pub const fn next_deadline(&self) -> Option<Instant> {
        self.session.next_deadline()
    }

    /// Returns the next action to apply to the core.
    pub fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        self.session.poll_action()
    }

    /// Returns the next application event.
    pub fn poll_event(&mut self) -> Option<ServerEvent<'_>> {
        if let Some(error) = self.error.take() {
            return Some(ServerEvent::Error(error));
        }
        let event = self.session.poll_event()?;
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
        self.session.respond_with(now, spec)?;
        Ok(())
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
        self.session.respond_error(now, code)?;
        Ok(())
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
        self.session.respond_with(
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
        )?;
        Ok(())
    }
}
