//! AVRCP 1.6 cover art over OBEX/BIP Image Pull.
//!
//! Cover art is a separate transport from AVCTP: it runs BIP Image Pull over an
//! OBEX L2CAP channel. [`AvrcpCoverArt`] owns that transport and is sized
//! independently from [`crate::AvrcpTarget`] or [`crate::AvrcpController`].
//!
//! Applications that want cover art create an `AvrcpCoverArt`, register its
//! PSM with [`AvrcpCoverArt::register_psm`] (target role), and forward every
//! core event to both the AVRCP facade and the cover-art facade. Actions from
//! both are applied to the core stack. Applications that do not want cover art
//! simply never instantiate it; the core AVRCP facades carry no cover-art
//! state or buffers.

use bt_classic_core::{
    DEFAULT_MTU, Event, HostOps, L2capAction, L2capChannelParams, LinkEvent, Listening, OwnerId,
    Psm, PsmPolicy, Registrar, SecurityRequirements, Timeline,
};
use bt_classic_obex::{
    BipClient, BipClientConfig, BipClientEvent, BipObjectType, BipServer, BipServerEvent,
    ImageHandle, ObexL2capConfig, ObexState, ResponseCode,
};
use bt_core::{ConnHandle, Duration, Error as CoreError, Instant, Status};

use crate::error::Error;
use crate::profile::{AvrcpRole, DEFAULT_SDP_MAX_BYTES};

/// The kind of image transferred over the AVRCP 1.6 cover-art channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum CoverArtKind {
    /// An image-properties document (`x-bt/img-properties`).
    Properties,
    /// A full image (`x-bt/img-img`).
    Image,
    /// A linked thumbnail (`x-bt/img-thm`).
    Thumbnail,
}

impl CoverArtKind {
    /// Returns the BIP object type.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Properties => bt_classic_obex::IMAGE_PROPERTIES_TYPE,
            Self::Image => bt_classic_obex::IMAGE_TYPE,
            Self::Thumbnail => bt_classic_obex::LINKED_THUMBNAIL_TYPE,
        }
    }

    #[must_use]
    pub(crate) const fn from_object(object: BipObjectType) -> Self {
        match object {
            BipObjectType::ImageProperties => Self::Properties,
            BipObjectType::Image => Self::Image,
            BipObjectType::LinkedThumbnail => Self::Thumbnail,
        }
    }
}

/// Cover-art transport configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct AvrcpCoverArtConfig {
    /// Optional security requirements for the ACL link.
    pub security: Option<SecurityRequirements>,
    /// L2CAP parameters for the cover-art OBEX channel.
    pub params: L2capChannelParams,
    /// Maximum SDP response size used during BIP discovery.
    pub sdp_max_bytes: u16,
    /// Maximum OBEX packet size advertised and generated.
    ///
    /// The OBEX session clamps this to the facade's `PACKET` capacity.
    pub max_packet: u16,
    /// Request single-response mode for cover-art transfers.
    pub srm: bool,
    /// Time to wait for an OBEX response.
    pub response_timeout: Duration,
}

impl AvrcpCoverArtConfig {
    /// Cover-art defaults for the OBEX transport.
    pub const DEFAULT: Self = Self {
        security: None,
        params: L2capChannelParams::basic(DEFAULT_MTU),
        sdp_max_bytes: DEFAULT_SDP_MAX_BYTES,
        max_packet: 512,
        srm: true,
        response_timeout: Duration::from_secs(20),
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

impl Default for AvrcpCoverArtConfig {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// An application-visible cover-art event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AvrcpCoverArtEvent<'a> {
    /// The cover-art OBEX/BIP connection is established.
    Connected {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// A target received a BIP Image Pull request.
    ///
    /// The application answers with [`AvrcpCoverArt::respond_cover_art`] or
    /// [`AvrcpCoverArt::respond_cover_art_error`].
    Request {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The requested object type, when recognised.
        kind: Option<CoverArtKind>,
        /// The requested image handle, when supplied.
        image_handle: Option<ImageHandle>,
        /// Whether the peer requested single-response mode.
        srm: bool,
    },
    /// A target should continue streaming the current cover-art object.
    Continue {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The object being transferred.
        kind: CoverArtKind,
    },
    /// A cover-art body chunk was received.
    Data {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The object being transferred.
        kind: CoverArtKind,
        /// Chunk bytes. Valid until the next ingress call.
        data: &'a [u8],
        /// Whether this chunk ended the object.
        end: bool,
    },
    /// A cover-art transfer completed.
    Complete {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The object that was transferred, when known.
        kind: Option<CoverArtKind>,
        /// Final OBEX response code.
        response: ResponseCode,
    },
    /// A cover-art response header arrived before its body.
    Response {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The object being transferred, when known.
        kind: Option<CoverArtKind>,
        /// OBEX response code.
        response: ResponseCode,
        /// The `Length` header, when supplied.
        length: Option<u32>,
    },
    /// The cover-art OBEX connection closed.
    Disconnected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// HCI disconnect reason or local termination status.
        reason: Status,
    },
    /// The link does not satisfy the configured security policy.
    SecurityRequired {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Missing requirements.
        requirements: SecurityRequirements,
    },
    /// A recoverable or terminal profile error.
    Error(Error),
}

/// The default cover-art OBEX/BIP buffer capacities.
pub struct DefaultCoverArtProfile;

impl DefaultCoverArtProfile {
    /// Largest outbound OBEX packet.
    pub const PACKET: usize = 512;
    /// Largest body chunk retained in an event.
    pub const BODY: usize = 512;
    /// Number of queued L2CAP actions.
    pub const ACTIONS: usize = 8;
    /// Number of queued OBEX events.
    pub const EVENTS: usize = 8;
    /// Number of queued outbound packets.
    pub const OUT: usize = 4;
}

/// Reduced cover-art OBEX/BIP buffer capacities.
pub struct SmallCoverArtProfile;

impl SmallCoverArtProfile {
    /// Largest outbound OBEX packet.
    pub const PACKET: usize = 256;
    /// Largest body chunk retained in an event.
    pub const BODY: usize = 256;
    /// Number of queued L2CAP actions.
    pub const ACTIONS: usize = 4;
    /// Number of queued OBEX events.
    pub const EVENTS: usize = 4;
    /// Number of queued outbound packets.
    pub const OUT: usize = 2;
}

/// A cover-art facade with the default capacities.
pub type DefaultAvrcpCoverArt = AvrcpCoverArt<
    { DefaultCoverArtProfile::PACKET },
    { DefaultCoverArtProfile::BODY },
    { DefaultCoverArtProfile::ACTIONS },
    { DefaultCoverArtProfile::EVENTS },
    { DefaultCoverArtProfile::OUT },
>;

/// A cover-art facade with reduced capacities.
pub type SmallAvrcpCoverArt = AvrcpCoverArt<
    { SmallCoverArtProfile::PACKET },
    { SmallCoverArtProfile::BODY },
    { SmallCoverArtProfile::ACTIONS },
    { SmallCoverArtProfile::EVENTS },
    { SmallCoverArtProfile::OUT },
>;

enum Transport<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> {
    Client(BipClient<PACKET, BODY, ACTIONS, EVENTS, OUT>),
    Server(BipServer<PACKET, BODY, ACTIONS, EVENTS, OUT>),
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> Transport<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error> {
        match self {
            Self::Client(client) => client.handle_core_event(now, event).map_err(Into::into),
            Self::Server(server) => server.handle_core_event(now, event).map_err(Into::into),
        }
    }

    fn handle_timeout(&mut self, now: Instant) {
        match self {
            Self::Client(client) => client.handle_timeout(now),
            Self::Server(server) => server.handle_timeout(now),
        }
    }

    fn next_deadline(&self) -> Option<Instant> {
        match self {
            Self::Client(client) => client.next_deadline(),
            Self::Server(server) => server.next_deadline(),
        }
    }

    fn state(&self) -> ObexState {
        match self {
            Self::Client(client) => client.state(),
            Self::Server(server) => server.state(),
        }
    }

    fn is_connected(&self) -> bool {
        match self {
            Self::Client(client) => client.is_connected(),
            Self::Server(server) => server.is_connected(),
        }
    }

    fn channel(&self) -> Option<bt_classic_core::ChannelId> {
        match self {
            Self::Client(client) => client.channel(),
            Self::Server(server) => server.channel(),
        }
    }

    fn connection_id(&self) -> Option<u32> {
        match self {
            Self::Client(client) => client.connection_id(),
            Self::Server(server) => server.connection_id(),
        }
    }

    fn peer_max_packet(&self) -> u16 {
        match self {
            Self::Client(client) => client.peer_max_packet(),
            Self::Server(server) => server.peer_max_packet(),
        }
    }

    fn events_dropped(&self) -> u32 {
        match self {
            Self::Client(client) => client.events_dropped(),
            Self::Server(server) => server.events_dropped(),
        }
    }

    fn protocol_errors(&self) -> u32 {
        match self {
            Self::Client(client) => client.protocol_errors(),
            Self::Server(server) => server.protocol_errors(),
        }
    }

    fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
        match self {
            Self::Client(client) => client.disconnect(now).map_err(Into::into),
            Self::Server(server) => server.disconnect(now).map_err(Into::into),
        }
    }
}

/// The AVRCP 1.6 cover-art transport.
///
/// `PACKET` bounds one outbound OBEX packet, `BODY` bounds one body chunk
/// retained in an event, and `ACTIONS`, `EVENTS`, and `OUT` bound the queued
/// actions, events, and outgoing packets. Keep `BODY >= PACKET`: an OBEX body
/// header larger than `BODY` is rejected as malformed.
pub struct AvrcpCoverArt<
    const PACKET: usize = { DefaultCoverArtProfile::PACKET },
    const BODY: usize = { DefaultCoverArtProfile::BODY },
    const ACTIONS: usize = { DefaultCoverArtProfile::ACTIONS },
    const EVENTS: usize = { DefaultCoverArtProfile::EVENTS },
    const OUT: usize = { DefaultCoverArtProfile::OUT },
> {
    role: AvrcpRole,
    config: AvrcpCoverArtConfig,
    transport: Transport<PACKET, BODY, ACTIONS, EVENTS, OUT>,
    handle: Option<ConnHandle>,
    listening: bool,
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> AvrcpCoverArt<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    /// Creates a cover-art transport for `role`.
    ///
    /// A target owns a BIP Imaging Responder; a controller owns a BIP Image
    /// Pull client.
    pub fn new(role: AvrcpRole, config: AvrcpCoverArtConfig) -> Result<Self, Error> {
        if ACTIONS == 0 || EVENTS == 0 || OUT == 0 {
            return Err(Error::InvalidParameter);
        }
        if PACKET < 3 || PACKET > u16::MAX as usize {
            return Err(Error::InvalidParameter);
        }
        if BODY < PACKET {
            // A body header that does not fit in `BODY` is rejected, not
            // truncated, so the transport could not complete a transfer.
            return Err(Error::InvalidParameter);
        }
        let obex = ObexL2capConfig {
            obex: bt_classic_obex::ObexConfig {
                target: None,
                srm: config.srm,
                max_packet: config.max_packet,
                response_timeout: config.response_timeout,
            },
            security: config.security,
            params: config.params,
        };
        let transport = match role {
            AvrcpRole::Controller => Transport::Client(BipClient::new(BipClientConfig {
                obex,
                discovery_uuid: bt_core::well_known::IMAGING_RESPONDER,
                sdp_max_bytes: config.sdp_max_bytes,
            })?),
            AvrcpRole::Target => Transport::Server(BipServer::new(obex)?),
        };
        Ok(Self {
            role,
            config,
            transport,
            handle: None,
            listening: false,
        })
    }

    /// Returns the local role.
    #[must_use]
    pub const fn role(&self) -> AvrcpRole {
        self.role
    }

    /// Returns the transport configuration.
    #[must_use]
    pub const fn config(&self) -> AvrcpCoverArtConfig {
        self.config
    }

    /// Registers the OBEX PSM with the transport's channel policy.
    pub fn register_psm(&self, stack: &mut impl HostOps, owner: OwnerId) -> Result<(), CoreError> {
        stack.register_psm_for(Psm::OBEX, owner, self.config.psm_policy())
    }

    /// Accepts inbound OBEX channels.
    ///
    /// Only a target can listen.
    pub fn listen(&mut self, now: Instant) -> Result<(), Error> {
        let Transport::Server(server) = &mut self.transport else {
            return Err(Error::UnexpectedState);
        };
        server.listen(now)?;
        self.listening = true;
        Ok(())
    }

    /// Returns whether the transport is accepting inbound OBEX channels.
    #[must_use]
    pub const fn is_listening(&self) -> bool {
        self.listening
    }

    /// Opens the cover-art OBEX channel.
    ///
    /// `psm` is the OBEX PSM advertised by the target's AVRCP record. Pass
    /// `None` to perform a separate BIP service search instead. Only a
    /// controller can connect.
    ///
    /// # Discovery serialization
    ///
    /// The core runs one SDP client per link, so this BIP search cannot
    /// overlap with another profile's discovery. Call it once the AVRCP
    /// session is connected, or pass the PSM from
    /// [`crate::AvrcpController::peer_cover_art_psm`] to skip SDP entirely.
    pub fn connect(&mut self, now: Instant, psm: Option<u16>) -> Result<(), Error> {
        let Transport::Client(client) = &mut self.transport else {
            return Err(Error::UnexpectedState);
        };
        let handle = self.handle.ok_or(Error::UnexpectedState)?;
        match psm {
            Some(psm) => client.connect_direct(now, handle, psm),
            None => client.connect(now, handle),
        }
        .map_err(Into::into)
    }

    /// Closes the cover-art OBEX channel.
    pub fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
        self.transport.disconnect(now)
    }

    /// Returns the transport state.
    #[must_use]
    pub fn state(&self) -> ObexState {
        self.transport.state()
    }

    /// Returns whether the OBEX connection is established.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.transport.is_connected()
    }

    /// Returns the local L2CAP channel, once open.
    #[must_use]
    pub fn channel(&self) -> Option<bt_classic_core::ChannelId> {
        self.transport.channel()
    }

    /// Returns the OBEX connection identifier.
    #[must_use]
    pub fn connection_id(&self) -> Option<u32> {
        self.transport.connection_id()
    }

    /// Returns the peer's maximum OBEX packet length.
    #[must_use]
    pub fn peer_max_packet(&self) -> u16 {
        self.transport.peer_max_packet()
    }

    /// Returns the number of dropped events.
    #[must_use]
    pub fn events_dropped(&self) -> u32 {
        self.transport.events_dropped()
    }

    /// Returns the number of malformed packets observed.
    #[must_use]
    pub fn protocol_errors(&self) -> u32 {
        self.transport.protocol_errors()
    }

    /// Fetches image properties.
    pub fn get_cover_art_properties(
        &mut self,
        now: Instant,
        handle: ImageHandle,
    ) -> Result<(), Error> {
        let Transport::Client(client) = &mut self.transport else {
            return Err(Error::UnexpectedState);
        };
        client.get_image_properties(now, handle).map_err(Into::into)
    }

    /// Fetches a cover-art image.
    pub fn get_cover_art_image(
        &mut self,
        now: Instant,
        handle: ImageHandle,
        descriptor: Option<&[u8]>,
    ) -> Result<(), Error> {
        let Transport::Client(client) = &mut self.transport else {
            return Err(Error::UnexpectedState);
        };
        client
            .get_image(now, handle, descriptor)
            .map_err(Into::into)
    }

    /// Fetches a linked cover-art thumbnail.
    pub fn get_cover_art_thumbnail(
        &mut self,
        now: Instant,
        handle: ImageHandle,
    ) -> Result<(), Error> {
        let Transport::Client(client) = &mut self.transport else {
            return Err(Error::UnexpectedState);
        };
        client.get_linked_thumbnail(now, handle).map_err(Into::into)
    }

    /// Answers a BIP Image Pull request with the next body chunk.
    ///
    /// `length` is the complete object length; `data` is this chunk. Set
    /// `end_of_body` on the final chunk.
    pub fn respond_cover_art(
        &mut self,
        now: Instant,
        kind: CoverArtKind,
        length: u32,
        data: &[u8],
        end_of_body: bool,
    ) -> Result<(), Error> {
        let Transport::Server(server) = &mut self.transport else {
            return Err(Error::UnexpectedState);
        };
        match kind {
            CoverArtKind::Properties => {
                server.respond_properties(now, ResponseCode::Success, length, data, end_of_body)
            }
            CoverArtKind::Image => {
                server.respond_image(now, BipObjectType::Image, length, data, end_of_body)
            }
            CoverArtKind::Thumbnail => server.respond_image(
                now,
                BipObjectType::LinkedThumbnail,
                length,
                data,
                end_of_body,
            ),
        }
        .map_err(Into::into)
    }

    /// Answers a BIP Image Pull request with an error.
    pub fn respond_cover_art_error(
        &mut self,
        now: Instant,
        code: ResponseCode,
    ) -> Result<(), Error> {
        let Transport::Server(server) = &mut self.transport else {
            return Err(Error::UnexpectedState);
        };
        server.respond_error(now, code).map_err(Into::into)
    }

    /// Consumes one core event.
    pub fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error> {
        if let Some(link) = event.link() {
            match link {
                LinkEvent::Connected { handle, .. } => self.handle = Some(handle),
                LinkEvent::Disconnected { .. } => self.handle = None,
                LinkEvent::SecurityRequired { .. } | LinkEvent::SecurityState { .. } => {}
            }
        }
        self.transport.handle_core_event(now, event)
    }

    /// Expires timers.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.transport.handle_timeout(now);
    }

    /// Returns the next timer deadline.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        self.transport.next_deadline()
    }

    /// Returns the next action to apply to the core.
    pub fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        match &mut self.transport {
            Transport::Client(client) => client.poll_action(),
            Transport::Server(server) => server.poll_action(),
        }
    }

    /// Returns the next application event.
    pub fn poll_event(&mut self) -> Option<AvrcpCoverArtEvent<'_>> {
        match &mut self.transport {
            Transport::Client(client) => {
                let event = client.poll_event()?;
                Some(match event {
                    BipClientEvent::Connected { handle, .. } => {
                        AvrcpCoverArtEvent::Connected { handle }
                    }
                    BipClientEvent::Response {
                        handle,
                        object,
                        code,
                        length,
                    } => AvrcpCoverArtEvent::Response {
                        handle,
                        kind: object.map(CoverArtKind::from_object),
                        response: code,
                        length,
                    },
                    BipClientEvent::Data {
                        handle,
                        object,
                        data,
                        end,
                    } => AvrcpCoverArtEvent::Data {
                        handle,
                        kind: CoverArtKind::from_object(object),
                        data,
                        end,
                    },
                    BipClientEvent::Complete {
                        handle,
                        object,
                        response,
                    } => AvrcpCoverArtEvent::Complete {
                        handle,
                        kind: Some(CoverArtKind::from_object(object)),
                        response,
                    },
                    BipClientEvent::Disconnected { handle, reason } => {
                        AvrcpCoverArtEvent::Disconnected { handle, reason }
                    }
                    BipClientEvent::SecurityRequired {
                        handle,
                        requirements,
                    } => AvrcpCoverArtEvent::SecurityRequired {
                        handle,
                        requirements,
                    },
                    BipClientEvent::Error(error) => AvrcpCoverArtEvent::Error(Error::Obex(error)),
                })
            }
            Transport::Server(server) => {
                let event = server.poll_event()?;
                Some(match event {
                    BipServerEvent::Connected { handle, .. } => {
                        AvrcpCoverArtEvent::Connected { handle }
                    }
                    BipServerEvent::Request { handle, request } => AvrcpCoverArtEvent::Request {
                        handle,
                        kind: request.object.map(CoverArtKind::from_object),
                        image_handle: request.image_handle,
                        srm: request.srm,
                    },
                    BipServerEvent::Continue { handle, object } => AvrcpCoverArtEvent::Continue {
                        handle,
                        kind: CoverArtKind::from_object(object),
                    },
                    BipServerEvent::Data { handle, data, end } => AvrcpCoverArtEvent::Data {
                        handle,
                        kind: CoverArtKind::Image,
                        data,
                        end,
                    },
                    BipServerEvent::Complete { handle, response } => AvrcpCoverArtEvent::Complete {
                        handle,
                        kind: None,
                        response,
                    },
                    BipServerEvent::Disconnected { handle, reason } => {
                        AvrcpCoverArtEvent::Disconnected { handle, reason }
                    }
                    BipServerEvent::SecurityRequired {
                        handle,
                        requirements,
                    } => AvrcpCoverArtEvent::SecurityRequired {
                        handle,
                        requirements,
                    },
                    BipServerEvent::Error(error) => AvrcpCoverArtEvent::Error(Error::Obex(error)),
                })
            }
        }
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> bt_classic_core::ActionSource for AvrcpCoverArt<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    type Action<'a>
        = L2capAction<'a>
    where
        Self: 'a;

    fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        AvrcpCoverArt::poll_action(self)
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> Registrar for AvrcpCoverArt<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    fn register<S: HostOps>(&self, stack: &mut S, owner: OwnerId) -> Result<(), Error> {
        self.register_psm(stack, owner).map_err(Error::Core)
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> Timeline for AvrcpCoverArt<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    fn handle_timeout(&mut self, now: Instant) {
        AvrcpCoverArt::handle_timeout(self, now);
    }

    fn next_deadline(&self) -> Option<Instant> {
        AvrcpCoverArt::next_deadline(self)
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> Listening for AvrcpCoverArt<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    fn listen(&mut self, now: Instant) -> Result<(), Error> {
        AvrcpCoverArt::listen(self, now)
    }

    fn is_listening(&self) -> bool {
        AvrcpCoverArt::is_listening(self)
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> bt_classic_core::CoreEventHandler for AvrcpCoverArt<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    type Error = Error;

    fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Self::Error> {
        AvrcpCoverArt::handle_core_event(self, now, event)
    }
}
