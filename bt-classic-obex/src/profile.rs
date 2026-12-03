//! Public OBEX session configuration, actions, and events.

use bt_classic_core::{
    ConnHandle, L2capChannelParams, PsmPolicy, SecurityRequirements, Status, Uuid,
};

use crate::error::Error;
use crate::header::Bytes;
use crate::packet::ResponseCode;

/// Maximum `Name` header bytes retained in an event.
pub const MAX_NAME: usize = 64;
/// Maximum `Type` header bytes retained in an event.
pub const MAX_OBJECT_TYPE: usize = 64;
/// Maximum BIP image-handle bytes retained in an event.
pub const MAX_IMAGE_HANDLE: usize = 16;
/// Maximum BIP image-descriptor bytes retained in an event.
pub const MAX_IMAGE_DESCRIPTOR: usize = 64;
/// Maximum `Target` header bytes retained in an event.
pub const MAX_TARGET: usize = 16;
/// Maximum `ApplicationParameters` header bytes retained in an event.
pub const MAX_APPLICATION_PARAMETERS: usize = 255;

/// The local role of an [`super::ObexSession`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ObexRole {
    /// Opens OBEX connections and issues `GET`/`PUT` requests.
    Client,
    /// Accepts OBEX connections and answers requests.
    Server,
}

/// The public session state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ObexState {
    /// No link or operation is active.
    Idle,
    /// Waiting for an ACL connection.
    WaitingForLink,
    /// Waiting for the configured link security.
    WaitingForSecurity,
    /// Discovering the peer's BIP service over SDP.
    Discovering,
    /// Opening the L2CAP channel.
    Connecting,
    /// Waiting for the peer's `CONNECT` response.
    Negotiating,
    /// The OBEX connection is established.
    Connected,
    /// A `GET`, `PUT`, or `ABORT` operation is in progress.
    Receiving,
    /// A `DISCONNECT` request is in progress.
    Disconnecting,
    /// The server is ready to accept inbound OBEX connections.
    Listening,
}

/// A decoded request operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ObexOperation {
    /// `CONNECT`.
    Connect {
        /// OBEX version.
        version: u8,
        /// Flags.
        flags: u8,
        /// Maximum packet length accepted by the peer.
        max_packet: u16,
    },
    /// `DISCONNECT`.
    Disconnect,
    /// `GET`.
    Get {
        /// Whether this is the final packet of the operation.
        final_packet: bool,
    },
    /// `PUT`.
    Put {
        /// Whether this is the final packet of the object.
        final_packet: bool,
    },
    /// `SETPATH`.
    SetPath {
        /// Directory-up and create flags.
        flags: u8,
    },
    /// `ABORT`.
    Abort,
    /// An unsupported operation.
    Unknown(u8),
}

/// The headers retained from one OBEX packet.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ObexHeaders {
    /// `ConnectionId`.
    pub connection_id: Option<u32>,
    /// `Length`.
    pub length: Option<u32>,
    /// `Name` decoded as ASCII.
    pub name: Option<Bytes<MAX_NAME>>,
    /// `Type` without its trailing NUL.
    pub object_type: Option<Bytes<MAX_OBJECT_TYPE>>,
    /// BIP `ImageHandle` decoded as ASCII.
    pub image_handle: Option<Bytes<MAX_IMAGE_HANDLE>>,
    /// BIP `ImageDescriptor`.
    pub image_descriptor: Option<Bytes<MAX_IMAGE_DESCRIPTOR>>,
    /// `ApplicationParameters` for profiles such as PBAP.
    pub application_parameters: Option<Bytes<MAX_APPLICATION_PARAMETERS>>,
    /// `Target`.
    pub target: Option<Bytes<MAX_TARGET>>,
    /// `SingleResponseMode`.
    pub srm: Option<u8>,
    /// `SingleResponseModeParameters`.
    pub srmp: Option<u8>,
    /// Whether a `Body` or `EndOfBody` header was present.
    pub has_body: bool,
    /// Whether the body header was `EndOfBody`.
    pub end_of_body: bool,
}

/// A request received by a server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ObexRequest {
    /// The decoded operation.
    pub operation: ObexOperation,
    /// The request headers.
    pub headers: ObexHeaders,
}

/// A response received by a client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ObexResponse {
    /// The response code.
    pub code: ResponseCode,
    /// The response headers.
    pub headers: ObexHeaders,
}

/// An application-visible OBEX event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObexEvent<'a> {
    /// The OBEX connection is established.
    Connected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Server-assigned connection identifier.
        connection_id: u32,
        /// Peer's maximum OBEX packet length.
        max_packet: u16,
    },
    /// The peer sent a request. The application answers with
    /// [`super::ObexSession::respond`].
    Request {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The request.
        request: ObexRequest,
    },
    /// The peer answered a request.
    Response {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The response.
        response: ObexResponse,
    },
    /// A body chunk was received.
    Data {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Chunk bytes.
        data: &'a [u8],
        /// Whether this chunk ended the object.
        end: bool,
    },
    /// A client operation completed.
    Complete {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Final response code.
        response: ResponseCode,
    },
    /// The OBEX connection is closed.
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

/// The headers of one `GET` request.
///
/// This is the generic form used by profiles whose requests carry a `Name`,
/// `ApplicationParameters`, or profile-specific headers. [`super::ObexSession::get`]
/// is the BIP-oriented convenience wrapper.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GetRequest<'a> {
    /// `Name` header.
    pub name: Option<&'a [u8]>,
    /// `Type` header.
    pub object_type: Option<&'a [u8]>,
    /// `ApplicationParameters` header.
    pub application_parameters: Option<&'a [u8]>,
    /// BIP `ImageHandle` header.
    pub image_handle: Option<&'a [u8]>,
    /// BIP `ImageDescriptor` header.
    pub image_descriptor: Option<&'a [u8]>,
}

/// The headers of one server response.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResponseSpec<'a> {
    /// The response code.
    pub code: ResponseCode,
    /// `Name` header.
    pub name: Option<&'a [u8]>,
    /// `Type` header.
    pub object_type: Option<&'a [u8]>,
    /// `Length` header.
    pub length: Option<u32>,
    /// `ApplicationParameters` header.
    pub application_parameters: Option<&'a [u8]>,
    /// `Body` or `EndOfBody` bytes.
    pub body: &'a [u8],
    /// Whether the body header is `EndOfBody`.
    pub end_of_body: bool,
}

impl<'a> ResponseSpec<'a> {
    /// Creates a response with no headers and no body.
    #[must_use]
    pub const fn new(code: ResponseCode) -> Self {
        Self {
            code,
            name: None,
            object_type: None,
            length: None,
            application_parameters: None,
            body: &[],
            end_of_body: false,
        }
    }
}

/// OBEX session configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObexConfig {
    /// Required link security, or `None` to accept any link.
    pub security: Option<SecurityRequirements>,
    /// L2CAP parameters for the OBEX channel.
    pub params: L2capChannelParams,
    /// `Target` header sent in `CONNECT`. BIP cover-art clients use the
    /// cover-art UUID; `None` omits the header.
    pub target: Option<[u8; 16]>,
    /// Service UUID to search for when discovering the peer.
    pub discovery_uuid: Uuid,
    /// Request single-response mode for client operations.
    pub srm: bool,
    /// Maximum OBEX packet size advertised and generated.
    pub max_packet: u16,
    /// Maximum SDP response size.
    pub sdp_max_bytes: u16,
    /// Time to wait for an OBEX response.
    pub response_timeout: bt_classic_core::Duration,
}

impl ObexConfig {
    /// The default configuration.
    pub const DEFAULT: Self = Self {
        security: Some(SecurityRequirements {
            authentication: true,
            encryption: true,
            mitm_protection: false,
            authorization: false,
        }),
        params: L2capChannelParams::basic(bt_classic_core::DEFAULT_MTU),
        target: None,
        discovery_uuid: bt_classic_core::well_known::IMAGING_RESPONDER,
        srm: true,
        max_packet: 512,
        sdp_max_bytes: 512,
        response_timeout: bt_classic_core::Duration::from_secs(20),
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

impl Default for ObexConfig {
    fn default() -> Self {
        Self::DEFAULT
    }
}
