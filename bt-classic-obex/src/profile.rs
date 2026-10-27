//! Public OBEX session configuration, actions, events, and inputs.

use bt_classic_core::{
    AttributeList, AttributeRange, BdAddr, ChannelDirection, ChannelId, ConnHandle,
    ConnectionResult, DefaultStack, Error as CoreError, Event, Instant, L2capChannelParams,
    PendingActions, PsmPolicy, SecurityRequirements, SecurityState, Status, Uuid, sdp::SdpError,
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

/// An application action that must be applied to the core.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObexAction<'a> {
    /// Open an SDP channel to the peer.
    SdpConnect {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// Issue a combined service search and attribute request.
    SdpSearch {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Service search pattern.
        pattern: &'a [Uuid],
        /// Attribute ranges to request.
        attributes: &'a [AttributeRange],
        /// Maximum response size.
        max_bytes: u16,
    },
    /// Continue an SDP transaction after a partial response.
    SdpContinue {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// Close the SDP channel.
    SdpDisconnect {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// Open the OBEX L2CAP channel.
    L2capConnect {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Destination PSM.
        psm: u16,
        /// Channel parameters.
        params: L2capChannelParams,
    },
    /// Accept an inbound L2CAP channel.
    L2capAccept {
        /// Local channel identifier.
        cid: ChannelId,
        /// Channel parameters.
        params: L2capChannelParams,
    },
    /// Reject an inbound L2CAP channel.
    L2capReject {
        /// Local channel identifier.
        cid: ChannelId,
        /// Rejection result.
        result: ConnectionResult,
    },
    /// Send one complete L2CAP SDU.
    L2capSend {
        /// Local channel identifier.
        cid: ChannelId,
        /// SDU bytes.
        data: &'a [u8],
    },
    /// Close the L2CAP channel.
    L2capDisconnect {
        /// Local channel identifier.
        cid: ChannelId,
    },
}

impl<'a> ObexAction<'a> {
    /// Applies this action to the core stack.
    ///
    /// Operations that return `WouldBlock` are queued in `pending` and must be
    /// retried with [`PendingActions::retry`] on a later service pass.
    pub fn apply(
        self,
        stack: &mut DefaultStack,
        now: Instant,
        pending: &mut PendingActions,
    ) -> Result<(), CoreError> {
        match self {
            Self::SdpConnect { handle } => pending.sdp.connect(stack, now, handle),
            Self::SdpSearch {
                handle,
                pattern,
                attributes,
                max_bytes,
            } => stack.sdp_search_attributes(handle, pattern, attributes, max_bytes),
            Self::SdpContinue { handle } => stack.sdp_continue(handle),
            Self::SdpDisconnect { handle } => pending.sdp.disconnect(stack, handle),
            Self::L2capConnect {
                handle,
                psm,
                params,
            } => pending.l2cap.connect(stack, now, handle, psm, params),
            Self::L2capAccept { cid, params } => {
                match stack.l2cap_accept_with_params(cid, params) {
                    Ok(()) | Err(CoreError::NotFound) => Ok(()),
                    Err(error) => Err(error),
                }
            }
            Self::L2capReject { cid, result } => match stack.l2cap_reject(cid, result) {
                Ok(()) | Err(CoreError::NotFound) => Ok(()),
                Err(error) => Err(error),
            },
            Self::L2capSend { cid, data } => pending.l2cap.send(stack, cid, data),
            Self::L2capDisconnect { cid } => pending.l2cap.disconnect(stack, cid),
        }
    }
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

/// A normalised core event forwarded to the profile.
#[derive(Clone, Copy, Debug)]
pub enum ObexInput<'a> {
    /// An ACL link was established.
    Connected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Peer address.
        addr: BdAddr,
    },
    /// The peer requested an inbound L2CAP channel.
    L2capChannelRequest {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Local channel identifier.
        cid: ChannelId,
        /// Requested PSM.
        psm: u16,
    },
    /// An L2CAP channel completed configuration.
    L2capChannelOpened {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Local channel identifier.
        cid: ChannelId,
        /// Channel PSM.
        psm: u16,
        /// Peer receive MTU.
        mtu: u16,
        /// Whether the local stack opened the channel or accepted it.
        direction: ChannelDirection,
    },
    /// A complete L2CAP SDU was received.
    L2capData {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Local channel identifier.
        cid: ChannelId,
        /// SDU bytes.
        data: &'a [u8],
    },
    /// An L2CAP channel closed.
    L2capChannelClosed {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Local channel identifier.
        cid: ChannelId,
        /// HCI disconnect reason.
        reason: Status,
    },
    /// An L2CAP channel has room for another SDU.
    L2capTxReady {
        /// Local channel identifier.
        cid: ChannelId,
    },
    /// The link security changed.
    SecurityState {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Current security state.
        state: SecurityState,
    },
    /// The core blocked a channel until the link is secured.
    SecurityRequired {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Missing requirements.
        requirements: SecurityRequirements,
    },
    /// The ACL link disconnected.
    Disconnected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// HCI disconnect reason.
        reason: Status,
    },
    /// An SDP service record was returned.
    SdpServiceRecord {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Record handle.
        record_handle: u32,
        /// Decoded attributes.
        attributes: AttributeList<'a>,
    },
    /// The SDP transaction completed.
    SdpComplete {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Total number of records.
        total_records: u16,
    },
    /// An SDP response is partial.
    SdpMore {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// An SDP transaction failed.
    SdpError {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Failure reason.
        error: SdpError,
    },
}

impl<'a> ObexInput<'a> {
    /// Maps a core event to the OBEX facade input it affects.
    ///
    /// Events that no OBEX session consumes return `None`.
    pub fn from_event(event: &Event<'a>) -> Option<Self> {
        Some(match event {
            Event::Connected { handle, addr, .. } => Self::Connected {
                handle: *handle,
                addr: *addr,
            },
            Event::L2capChannelRequest { handle, cid, psm } => Self::L2capChannelRequest {
                handle: *handle,
                cid: *cid,
                psm: *psm,
            },
            Event::L2capChannelOpened {
                handle,
                cid,
                psm,
                mtu,
                direction,
            } => Self::L2capChannelOpened {
                handle: *handle,
                cid: *cid,
                psm: *psm,
                mtu: *mtu,
                direction: *direction,
            },
            Event::L2capData { handle, cid, data } => Self::L2capData {
                handle: *handle,
                cid: *cid,
                data,
            },
            Event::L2capChannelClosed {
                handle,
                cid,
                reason,
            } => Self::L2capChannelClosed {
                handle: *handle,
                cid: *cid,
                reason: *reason,
            },
            Event::L2capTxReady { cid } => Self::L2capTxReady { cid: *cid },
            Event::SecurityRequired {
                handle,
                requirements,
                ..
            } => Self::SecurityRequired {
                handle: *handle,
                requirements: *requirements,
            },
            Event::Disconnected { handle, reason, .. } => Self::Disconnected {
                handle: *handle,
                reason: *reason,
            },
            Event::SdpServiceRecord {
                handle,
                record_handle,
                attributes,
            } => Self::SdpServiceRecord {
                handle: *handle,
                record_handle: *record_handle,
                attributes: *attributes,
            },
            Event::SdpComplete {
                handle,
                total_records,
            } => Self::SdpComplete {
                handle: *handle,
                total_records: *total_records,
            },
            Event::SdpMore { handle } => Self::SdpMore { handle: *handle },
            Event::SdpError { handle, error } => Self::SdpError {
                handle: *handle,
                error: *error,
            },
            _ => return None,
        })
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
