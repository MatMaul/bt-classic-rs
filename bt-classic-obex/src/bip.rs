//! Basic Imaging Profile (BIP) Image Pull helpers.
//!
//! AVRCP 1.6 cover art is BIP Image Pull over OBEX. The target exposes a
//! seven-character image handle through `DefaultCoverArt`; a controller fetches
//! image properties (`x-bt/img-properties`), the image (`x-bt/img-img`), or a
//! linked thumbnail (`x-bt/img-thm`) with that handle. This module provides
//! typed BIP helpers on top of the generic [`crate::ObexSession`].

use bt_classic_core::{
    CoreEventHandler, Event, HostOps, L2capAction, L2capEvent, LinkEvent, Listening, OwnerId,
    Registrar, SdpEvent, SecurityRequirements, Timeline, sdp::SDP_PSM,
};
use bt_core::{ConnHandle, Instant, Status, Uuid, well_known};

pub use crate::sdp;

use crate::error::Error;
use crate::header::Bytes;
use crate::l2cap::{ObexL2capConfig, ObexL2capTransport};
use crate::packet::ResponseCode;
use crate::profile::{MAX_IMAGE_DESCRIPTOR, ObexEvent, ObexOperation, ObexState};
use crate::protocol::ObexSession;

/// BIP image-properties object type.
pub const IMAGE_PROPERTIES_TYPE: &str = "x-bt/img-properties";
/// BIP image object type.
pub const IMAGE_TYPE: &str = "x-bt/img-img";
/// BIP linked-thumbnail object type.
pub const LINKED_THUMBNAIL_TYPE: &str = "x-bt/img-thm";

/// The AVRCP 1.6 cover-art OBEX target UUID.
pub const COVER_ART_TARGET: [u8; 16] = [
    0x71, 0x63, 0xdd, 0x54, 0x4a, 0x7e, 0x11, 0xe2, 0xb4, 0x7c, 0x00, 0x50, 0xc2, 0x49, 0x00, 0x48,
];

/// The AVRCP 1.6 cover-art OBEX target UUID as an SDP UUID.
pub const COVER_ART_UUID: Uuid = well_known::COVER_ART_OBEX;

/// A BIP object type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum BipObjectType {
    /// Image properties.
    ImageProperties,
    /// The image itself.
    Image,
    /// A linked thumbnail.
    LinkedThumbnail,
}

impl BipObjectType {
    /// Returns the OBEX `Type` string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ImageProperties => IMAGE_PROPERTIES_TYPE,
            Self::Image => IMAGE_TYPE,
            Self::LinkedThumbnail => LINKED_THUMBNAIL_TYPE,
        }
    }

    /// Returns the OBEX `Type` bytes.
    #[must_use]
    pub const fn as_bytes(self) -> &'static [u8] {
        self.as_str().as_bytes()
    }

    /// Matches an OBEX `Type` value, ignoring a trailing NUL.
    pub fn from_obex_type(value: &[u8]) -> Option<Self> {
        let value = match value.last() {
            Some(0) => &value[..value.len() - 1],
            _ => value,
        };
        if value == IMAGE_PROPERTIES_TYPE_BYTES {
            Some(Self::ImageProperties)
        } else if value == IMAGE_TYPE_BYTES {
            Some(Self::Image)
        } else if value == LINKED_THUMBNAIL_TYPE_BYTES {
            Some(Self::LinkedThumbnail)
        } else {
            None
        }
    }
}

const IMAGE_PROPERTIES_TYPE_BYTES: &[u8] = IMAGE_PROPERTIES_TYPE.as_bytes();
const IMAGE_TYPE_BYTES: &[u8] = IMAGE_TYPE.as_bytes();
const LINKED_THUMBNAIL_TYPE_BYTES: &[u8] = LINKED_THUMBNAIL_TYPE.as_bytes();

/// A seven-character BIP image handle.
#[derive(Clone, Copy, PartialEq, Eq, derive_more::Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[debug("ImageHandle({:?})", self.as_str())]
pub struct ImageHandle {
    bytes: [u8; 7],
    len: u8,
}

impl ImageHandle {
    /// The maximum handle length.
    pub const MAX_LEN: usize = 7;

    /// Creates a handle from ASCII.
    pub fn new(value: &str) -> Result<Self, Error> {
        Self::from_bytes(value.as_bytes())
    }

    /// Creates a handle from ASCII bytes.
    pub fn from_bytes(value: &[u8]) -> Result<Self, Error> {
        if value.is_empty() || value.len() > Self::MAX_LEN {
            return Err(Error::InvalidParameter);
        }
        if !value.iter().all(u8::is_ascii) {
            return Err(Error::InvalidParameter);
        }
        let mut bytes = [0u8; Self::MAX_LEN];
        bytes[..value.len()].copy_from_slice(value);
        Ok(Self {
            bytes,
            len: value.len() as u8,
        })
    }

    /// Returns the handle bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }

    /// Returns the handle as a string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        core::str::from_utf8(self.as_bytes()).unwrap_or("")
    }
}

/// A bounded subset of a BIP image-properties XML document.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ImageProperties {
    /// `<handle>`.
    pub handle: Option<ImageHandle>,
    /// `<name>`.
    pub name: Option<Bytes<64>>,
    /// `<format>`, for example `JPEG`.
    pub format: Option<Bytes<16>>,
    /// `<size>` in octets.
    pub size: Option<u32>,
    /// `<width>` in pixels.
    pub width: Option<u16>,
    /// `<height>` in pixels.
    pub height: Option<u16>,
    /// `<bits-per-pixel>`.
    pub bits_per_pixel: Option<u8>,
    /// `<encoding>`.
    pub encoding: Option<Bytes<16>>,
}

impl ImageProperties {
    /// Parses the common image-properties fields from an XML document.
    ///
    /// The parser is intentionally a bounded tag walker, not a general XML
    /// parser. Unknown elements are ignored and malformed values are omitted.
    pub fn parse(xml: &[u8]) -> Result<Self, Error> {
        let mut properties = Self::default();
        if let Some(handle) = tag_value(xml, b"<handle>", b"</handle>") {
            properties.handle = ImageHandle::from_bytes(handle).ok();
        }
        if let Some(value) = tag_value(xml, b"<name>", b"</name>") {
            properties.name = Bytes::from_slice(value).ok();
        }
        if let Some(value) = tag_value(xml, b"<format>", b"</format>") {
            properties.format = Bytes::from_slice(value).ok();
        }
        if let Some(value) = number(tag_value(xml, b"<size>", b"</size>")) {
            properties.size = u32::try_from(value).ok();
        }
        if let Some(value) = number(tag_value(xml, b"<width>", b"</width>")) {
            properties.width = u16::try_from(value).ok();
        }
        if let Some(value) = number(tag_value(xml, b"<height>", b"</height>")) {
            properties.height = u16::try_from(value).ok();
        }
        if let Some(value) = number(tag_value(xml, b"<bits-per-pixel>", b"</bits-per-pixel>")) {
            properties.bits_per_pixel = u8::try_from(value).ok();
        }
        if let Some(value) = tag_value(xml, b"<encoding>", b"</encoding>") {
            properties.encoding = Bytes::from_slice(value).ok();
        }
        Ok(properties)
    }
}

fn number(value: Option<&[u8]>) -> Option<u64> {
    let value = core::str::from_utf8(value?).ok()?;
    value.parse().ok()
}

fn tag_value<'a>(xml: &'a [u8], open: &[u8], close: &[u8]) -> Option<&'a [u8]> {
    let start = find(xml, open)? + open.len();
    let end = start + find(&xml[start..], close)?;
    Some(trim_ascii(&xml[start..end]))
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn trim_ascii(mut value: &[u8]) -> &[u8] {
    while value.first().is_some_and(u8::is_ascii_whitespace) {
        value = &value[1..];
    }
    while value.last().is_some_and(u8::is_ascii_whitespace) {
        value = &value[..value.len() - 1];
    }
    value
}

/// An application-visible BIP client event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BipClientEvent<'a> {
    /// The OBEX connection is established.
    Connected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// OBEX connection identifier.
        connection_id: u32,
    },
    /// A response was received.
    Response {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The active object type, when known.
        object: Option<BipObjectType>,
        /// The response code.
        code: ResponseCode,
        /// The `Length` header, when supplied.
        length: Option<u32>,
    },
    /// A body chunk was received.
    Data {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The active object type.
        object: BipObjectType,
        /// Chunk bytes.
        data: &'a [u8],
        /// Whether this chunk ended the object.
        end: bool,
    },
    /// An operation completed.
    Complete {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The object that was requested.
        object: BipObjectType,
        /// Final response code.
        response: ResponseCode,
    },
    /// The connection closed.
    Disconnected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// HCI disconnect reason.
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

/// BIP Image Pull client configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BipClientConfig {
    /// OBEX L2CAP transport policy.
    pub obex: ObexL2capConfig,
    /// Service UUID searched during SDP discovery.
    pub discovery_uuid: Uuid,
    /// Maximum SDP response size.
    pub sdp_max_bytes: u16,
}

impl BipClientConfig {
    /// The default configuration.
    pub const DEFAULT: Self = Self {
        obex: ObexL2capConfig::DEFAULT,
        discovery_uuid: well_known::IMAGING_RESPONDER,
        sdp_max_bytes: 512,
    };
}

impl Default for BipClientConfig {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// A BIP Image Pull client.
pub struct BipClient<
    const PACKET: usize = 512,
    const BODY: usize = 512,
    const ACTIONS: usize = 8,
    const EVENTS: usize = 8,
    const OUT: usize = 2,
> {
    core: ObexSession<PACKET, BODY, EVENTS, OUT>,
    transport: ObexL2capTransport<PACKET, BODY, ACTIONS, EVENTS, OUT>,
    discovery: sdp::ObexDiscovery<sdp::RecordInfo>,
    handle: Option<ConnHandle>,
    error: Option<Error>,
    now: Instant,
    active: Option<BipObjectType>,
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> bt_classic_core::ActionSource for BipClient<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    type Action<'a>
        = L2capAction<'a>
    where
        Self: 'a;

    fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        BipClient::poll_action(self)
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> BipClient<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    /// Creates a BIP Image Pull client configured for AVRCP cover art.
    pub fn new(config: BipClientConfig) -> Result<Self, Error> {
        let mut obex = config.obex;
        obex.obex.target = Some(COVER_ART_TARGET);
        let core = ObexSession::new(crate::ObexRole::Client, obex.obex)?;
        let transport = ObexL2capTransport::new(crate::ObexRole::Client, obex)?;
        Ok(Self {
            core,
            transport,
            discovery: sdp::ObexDiscovery::new(
                config.discovery_uuid,
                sdp::DISCOVERY_ATTRIBUTES,
                config.sdp_max_bytes,
            ),
            handle: None,
            error: None,
            now: Instant::ZERO,
            active: None,
        })
    }

    /// Starts BIP service discovery and connects.
    ///
    /// The ACL link must already be established. `handle` is used for the SDP
    /// search and then for the OBEX channel.
    pub fn connect(&mut self, now: Instant, handle: ConnHandle) -> Result<(), Error> {
        self.now = now;
        if self.discovery.is_active()
            || !matches!(
                self.transport.state(),
                ObexState::Idle | ObexState::WaitingForLink | ObexState::WaitingForSecurity
            )
        {
            return Err(Error::UnexpectedState);
        }
        self.handle = Some(handle);
        self.error = None;
        self.discovery.start(handle).map_err(Error::from)
    }

    /// Connects to a known cover-art OBEX PSM.
    pub fn connect_direct(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        psm: u16,
    ) -> Result<(), Error> {
        self.now = now;
        self.cancel_discovery();
        self.handle = Some(handle);
        self.error = None;
        self.transport
            .connect_direct(&mut self.core, now, handle, psm)
    }

    /// Closes the connection.
    pub fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        self.cancel_discovery();
        self.handle = None;
        self.transport.disconnect(&mut self.core, now)
    }

    /// Fetches image properties.
    pub fn get_image_properties(
        &mut self,
        now: bt_core::Instant,
        handle: ImageHandle,
    ) -> Result<(), Error> {
        self.transport.get(
            &mut self.core,
            now,
            IMAGE_PROPERTIES_TYPE.as_bytes(),
            Some(handle.as_bytes()),
            None,
        )?;
        self.active = Some(BipObjectType::ImageProperties);
        Ok(())
    }

    /// Fetches an image.
    pub fn get_image(
        &mut self,
        now: bt_core::Instant,
        handle: ImageHandle,
        descriptor: Option<&[u8]>,
    ) -> Result<(), Error> {
        self.transport.get(
            &mut self.core,
            now,
            IMAGE_TYPE.as_bytes(),
            Some(handle.as_bytes()),
            descriptor,
        )?;
        self.active = Some(BipObjectType::Image);
        Ok(())
    }

    /// Fetches a linked thumbnail.
    pub fn get_linked_thumbnail(
        &mut self,
        now: bt_core::Instant,
        handle: ImageHandle,
    ) -> Result<(), Error> {
        self.transport.get(
            &mut self.core,
            now,
            LINKED_THUMBNAIL_TYPE.as_bytes(),
            Some(handle.as_bytes()),
            None,
        )?;
        self.active = Some(BipObjectType::LinkedThumbnail);
        Ok(())
    }

    /// Returns the public session state, or `Discovering` while SDP is active.
    #[must_use]
    pub const fn state(&self) -> ObexState {
        if self.discovery.is_active() {
            ObexState::Discovering
        } else {
            self.transport.state()
        }
    }

    /// Returns whether the OBEX connection is established.
    #[must_use]
    pub const fn is_connected(&self) -> bool {
        self.core.is_connected()
    }

    /// Returns the OBEX connection identifier.
    pub fn connection_id(&self) -> Option<u32> {
        self.core.connection_id()
    }

    /// Returns the local L2CAP channel.
    pub const fn channel(&self) -> Option<bt_classic_core::ChannelId> {
        self.transport.channel()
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

    /// Returns the next action to apply to the core.
    pub fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        if let Some(action) = self.discovery.pop_action() {
            return Some(action);
        }
        self.transport.poll_action(&mut self.core)
    }

    /// Returns the next application event.
    pub fn poll_event(&mut self) -> Option<BipClientEvent<'_>> {
        if let Some(error) = self.error.take() {
            return Some(BipClientEvent::Error(error));
        }
        let active = self.active;
        let event = self.transport.poll_event(&mut self.core)?;
        Some(match event {
            ObexEvent::Connected {
                handle,
                connection_id,
                ..
            } => BipClientEvent::Connected {
                handle,
                connection_id,
            },
            ObexEvent::Response { handle, response } => BipClientEvent::Response {
                handle,
                object: active,
                code: response.code,
                length: response.headers.length,
            },
            ObexEvent::Data { handle, data, end } => match active {
                Some(object) => BipClientEvent::Data {
                    handle,
                    object,
                    data,
                    end,
                },
                None => BipClientEvent::Error(Error::UnexpectedState),
            },
            ObexEvent::Complete { handle, response } => {
                let object = self.active.take().unwrap_or(BipObjectType::Image);
                BipClientEvent::Complete {
                    handle,
                    object,
                    response,
                }
            }
            ObexEvent::Disconnected { handle, reason } => {
                self.active = None;
                BipClientEvent::Disconnected { handle, reason }
            }
            ObexEvent::SecurityRequired {
                handle,
                requirements,
            } => BipClientEvent::SecurityRequired {
                handle,
                requirements,
            },
            ObexEvent::Request { .. } => BipClientEvent::Error(Error::UnexpectedState),
            ObexEvent::Error(error) => {
                if !matches!(error, Error::Timeout) {
                    self.active = None;
                }
                BipClientEvent::Error(error)
            }
        })
    }

    /// Handles a normalised core event.
    pub fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error> {
        self.now = now;
        self.transport
            .handle_core_event(&mut self.core, now, event)?;
        if matches!(event.link(), Some(LinkEvent::Disconnected { .. })) {
            self.discovery.reset();
            self.handle = None;
        }
        match event.l2cap() {
            Some(L2capEvent::Opened {
                handle,
                cid,
                psm,
                direction,
                ..
            }) if psm == SDP_PSM => {
                self.discovery
                    .on_channel_opened(handle, cid, psm, direction);
            }
            Some(L2capEvent::Closed {
                handle,
                cid,
                psm,
                direction,
                ..
            }) => {
                let closed_early = self
                    .discovery
                    .on_channel_closed(handle, cid, psm, direction)
                    .is_err();
                if closed_early {
                    self.discovery.reset();
                    self.error = Some(Error::NotFound);
                }
            }
            _ => {}
        }
        if let Some(sdp) = event.sdp() {
            self.handle_sdp(sdp)?;
        }
        Ok(())
    }

    /// Advances time-based state.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.now = now;
        self.transport.handle_timeout(&mut self.core, now)
    }

    /// Returns the next timer deadline.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.core.next_deadline()
    }

    fn cancel_discovery(&mut self) {
        if self.discovery.is_active() {
            if let Some(handle) = self.handle {
                self.discovery.abort(handle);
            } else {
                self.discovery.reset();
            }
        }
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
                    sdp::parse_record(attributes)
                        .map(|info| info.usable_for_l2cap().then_some(info))
                        .map_err(|_| sdp::DiscoveryError::NotFound),
                );
                Ok(())
            }
            SdpEvent::More { handle } => {
                self.discovery.on_more(handle);
                Ok(())
            }
            SdpEvent::Complete { handle, .. } => {
                let result = self.discovery.on_complete(handle).map_err(Error::from);
                match result {
                    Ok(info) => {
                        let psm = info.l2cap_psm.unwrap_or(sdp::PSM);
                        self.handle = Some(handle);
                        self.transport
                            .connect_direct(&mut self.core, self.now, handle, psm)
                    }
                    Err(error) => {
                        self.error = Some(error);
                        Ok(())
                    }
                }
            }
            SdpEvent::Error { handle, error } => {
                let _ = self.discovery.on_error(handle, error);
                self.error = Some(Error::Sdp(error));
                Ok(())
            }
        }
    }
}

/// A request summarised for a BIP server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BipRequest {
    /// The decoded OBEX operation.
    pub operation: ObexOperation,
    /// The requested object type, when recognised.
    pub object: Option<BipObjectType>,
    /// The requested image handle.
    pub image_handle: Option<ImageHandle>,
    /// The requested image descriptor.
    pub image_descriptor: Option<Bytes<MAX_IMAGE_DESCRIPTOR>>,
    /// `ConnectionId`, when supplied.
    pub connection_id: Option<u32>,
    /// `Length`, when supplied.
    pub length: Option<u32>,
    /// Whether the peer requested single-response mode.
    pub srm: bool,
    /// The client's `SingleResponseModeParameters` value.
    pub srmp: Option<u8>,
}

/// An application-visible BIP server event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BipServerEvent<'a> {
    /// The OBEX connection is established.
    Connected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// OBEX connection identifier.
        connection_id: u32,
    },
    /// A new object was requested.
    Request {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The request summary.
        request: BipRequest,
    },
    /// A `GET` continuation arrived for the active object.
    Continue {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The object being transferred.
        object: BipObjectType,
    },
    /// A `PUT` body chunk was received.
    Data {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Chunk bytes.
        data: &'a [u8],
        /// Whether this chunk ended the object.
        end: bool,
    },
    /// A non-`GET` operation completed.
    Complete {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Response code sent or received.
        response: ResponseCode,
    },
    /// The connection closed.
    Disconnected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// HCI disconnect reason.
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

/// A BIP Imaging Responder.
pub struct BipServer<
    const PACKET: usize = 512,
    const BODY: usize = 512,
    const ACTIONS: usize = 8,
    const EVENTS: usize = 8,
    const OUT: usize = 2,
> {
    core: ObexSession<PACKET, BODY, EVENTS, OUT>,
    transport: ObexL2capTransport<PACKET, BODY, ACTIONS, EVENTS, OUT>,
    active: Option<BipObjectType>,
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> bt_classic_core::ActionSource for BipServer<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    type Action<'a>
        = L2capAction<'a>
    where
        Self: 'a;

    fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        BipServer::poll_action(self)
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> BipServer<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    /// Creates a BIP Imaging Responder configured for AVRCP cover art.
    pub fn new(mut config: ObexL2capConfig) -> Result<Self, Error> {
        config.obex.target = Some(COVER_ART_TARGET);
        let core = ObexSession::new(crate::ObexRole::Server, config.obex)?;
        let transport = ObexL2capTransport::new(crate::ObexRole::Server, config)?;
        Ok(Self {
            core,
            transport,
            active: None,
        })
    }

    /// Accepts inbound OBEX channels.
    pub fn listen(&mut self, now: bt_core::Instant) -> Result<(), Error> {
        self.transport.listen(&mut self.core, now)
    }

    /// Closes the connection.
    pub fn disconnect(&mut self, now: bt_core::Instant) -> Result<(), Error> {
        self.transport.disconnect(&mut self.core, now)
    }

    /// Answers an image-properties request.
    pub fn respond_properties(
        &mut self,
        now: bt_core::Instant,
        code: ResponseCode,
        length: u32,
        body: &[u8],
        end_of_body: bool,
    ) -> Result<(), Error> {
        self.transport.respond(
            &mut self.core,
            now,
            code,
            Some(IMAGE_PROPERTIES_TYPE.as_bytes()),
            Some(length),
            body,
            end_of_body,
        )
    }

    /// Answers an image or thumbnail request.
    pub fn respond_image(
        &mut self,
        now: bt_core::Instant,
        object: BipObjectType,
        length: u32,
        body: &[u8],
        end_of_body: bool,
    ) -> Result<(), Error> {
        self.transport.respond(
            &mut self.core,
            now,
            if end_of_body {
                ResponseCode::Success
            } else {
                ResponseCode::Continue
            },
            Some(object.as_bytes()),
            Some(length),
            body,
            end_of_body,
        )
    }

    /// Answers with an error and no object.
    pub fn respond_error(
        &mut self,
        now: bt_core::Instant,
        code: ResponseCode,
    ) -> Result<(), Error> {
        self.transport.respond_error(&mut self.core, now, code)
    }

    /// Returns the public session state.
    #[must_use]
    pub const fn state(&self) -> ObexState {
        self.transport.state()
    }

    /// Returns whether the OBEX connection is established.
    #[must_use]
    pub const fn is_connected(&self) -> bool {
        self.core.is_connected()
    }

    /// Returns the OBEX connection identifier.
    pub fn connection_id(&self) -> Option<u32> {
        self.core.connection_id()
    }

    /// Returns the local L2CAP channel.
    pub const fn channel(&self) -> Option<bt_classic_core::ChannelId> {
        self.transport.channel()
    }

    /// Returns the peer's maximum OBEX packet length.
    #[must_use]
    pub const fn peer_max_packet(&self) -> u16 {
        self.core.peer_max_packet()
    }

    /// Returns the next action to apply to the core.
    pub fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        self.transport.poll_action(&mut self.core)
    }

    /// Returns the next application event.
    pub fn poll_event(&mut self) -> Option<BipServerEvent<'_>> {
        let active = self.active;
        let event = self.transport.poll_event(&mut self.core)?;
        Some(match event {
            ObexEvent::Connected {
                handle,
                connection_id,
                ..
            } => BipServerEvent::Connected {
                handle,
                connection_id,
            },
            ObexEvent::Request { handle, request } => {
                let image_handle = request
                    .headers
                    .image_handle
                    .as_ref()
                    .and_then(|handle| ImageHandle::from_bytes(handle.as_slice()).ok());
                let image_descriptor = request.headers.image_descriptor;
                let object = request
                    .headers
                    .object_type
                    .as_ref()
                    .and_then(|object_type| BipObjectType::from_obex_type(object_type.as_slice()));
                if matches!(request.operation, ObexOperation::Get { .. }) {
                    if object.is_some() {
                        self.active = object;
                    } else if let Some(active) = active {
                        return Some(BipServerEvent::Continue {
                            handle,
                            object: active,
                        });
                    }
                }
                let request = BipRequest {
                    operation: request.operation,
                    object,
                    image_handle,
                    image_descriptor,
                    connection_id: request.headers.connection_id,
                    length: request.headers.length,
                    srm: request.headers.srm == Some(1),
                    srmp: request.headers.srmp,
                };
                BipServerEvent::Request { handle, request }
            }
            ObexEvent::Data { handle, data, end } => BipServerEvent::Data { handle, data, end },
            ObexEvent::Complete { handle, response } => {
                BipServerEvent::Complete { handle, response }
            }
            ObexEvent::Response { handle, response } => BipServerEvent::Complete {
                handle,
                response: response.code,
            },
            ObexEvent::Disconnected { handle, reason } => {
                self.active = None;
                BipServerEvent::Disconnected { handle, reason }
            }
            ObexEvent::SecurityRequired {
                handle,
                requirements,
            } => BipServerEvent::SecurityRequired {
                handle,
                requirements,
            },
            ObexEvent::Error(error) => BipServerEvent::Error(error),
        })
    }

    /// Handles a normalised core event.
    pub fn handle_core_event(
        &mut self,
        now: bt_core::Instant,
        event: &Event<'_>,
    ) -> Result<(), Error> {
        self.transport.handle_core_event(&mut self.core, now, event)
    }

    /// Advances time-based state.
    pub fn handle_timeout(&mut self, now: bt_core::Instant) {
        self.transport.handle_timeout(&mut self.core, now)
    }

    /// Returns the next timer deadline.
    pub fn next_deadline(&self) -> Option<bt_core::Instant> {
        self.core.next_deadline()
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
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> CoreEventHandler for BipClient<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    type Error = Error;

    fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Self::Error> {
        BipClient::handle_core_event(self, now, event)
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> Registrar for BipClient<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    fn register<S: HostOps>(&self, stack: &mut S, owner: OwnerId) -> Result<(), Error> {
        self.transport
            .register_psms(stack, owner)
            .map_err(Error::Core)
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> Timeline for BipClient<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    fn handle_timeout(&mut self, now: Instant) {
        BipClient::handle_timeout(self, now);
    }

    fn next_deadline(&self) -> Option<Instant> {
        BipClient::next_deadline(self)
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> CoreEventHandler for BipServer<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    type Error = Error;

    fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Self::Error> {
        BipServer::handle_core_event(self, now, event)
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> Registrar for BipServer<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    fn register<S: HostOps>(&self, stack: &mut S, owner: OwnerId) -> Result<(), Error> {
        self.transport
            .register_psms(stack, owner)
            .map_err(Error::Core)
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> Timeline for BipServer<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    fn handle_timeout(&mut self, now: Instant) {
        BipServer::handle_timeout(self, now);
    }

    fn next_deadline(&self) -> Option<Instant> {
        BipServer::next_deadline(self)
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> Listening for BipServer<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    fn listen(&mut self, now: Instant) -> Result<(), Error> {
        BipServer::listen(self, now)
    }

    fn is_listening(&self) -> bool {
        self.transport.is_listening()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn image_handle_is_bounded_ascii() {
        assert_eq!(ImageHandle::new("1234567").unwrap().as_str(), "1234567");
        assert_eq!(ImageHandle::new(""), Err(Error::InvalidParameter));
        assert_eq!(ImageHandle::new("12345678"), Err(Error::InvalidParameter));
        assert_eq!(ImageHandle::new("1234é"), Err(Error::InvalidParameter));
    }

    #[test]
    fn object_types_match_the_obex_strings() {
        assert_eq!(
            BipObjectType::from_obex_type(b"x-bt/img-img"),
            Some(BipObjectType::Image)
        );
        assert_eq!(
            BipObjectType::from_obex_type(b"x-bt/img-thm\0"),
            Some(BipObjectType::LinkedThumbnail)
        );
        assert_eq!(
            BipObjectType::from_obex_type(b"x-bt/img-properties"),
            Some(BipObjectType::ImageProperties)
        );
        assert_eq!(BipObjectType::from_obex_type(b"text/plain"), None);
    }

    #[test]
    fn parses_image_properties_xml() {
        let xml = br#"<?xml version="1.0"?>
            <image-properties>
                <handle>1234567</handle>
                <name>cover.jpg</name>
                <format>JPEG</format>
                <size>23000</size>
                <width>300</width>
                <height>300</height>
                <bits-per-pixel>24</bits-per-pixel>
                <encoding>JPEG</encoding>
            </image-properties>"#;
        let properties = ImageProperties::parse(xml).unwrap();
        assert_eq!(properties.handle.unwrap().as_str(), "1234567");
        assert_eq!(properties.name.unwrap().as_str(), Some("cover.jpg"));
        assert_eq!(properties.format.unwrap().as_str(), Some("JPEG"));
        assert_eq!(properties.size, Some(23000));
        assert_eq!(properties.width, Some(300));
        assert_eq!(properties.height, Some(300));
        assert_eq!(properties.bits_per_pixel, Some(24));
    }

    #[test]
    fn cover_art_target_matches_the_uuid() {
        assert!(COVER_ART_UUID.matches(Uuid::Uuid128(COVER_ART_TARGET)));
    }
}
