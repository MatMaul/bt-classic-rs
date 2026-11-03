//! Application-facing events.

use core::marker::PhantomData;

use crate::addr::{BdAddr, ClassOfDevice, ConnHandle, LinkKey, LinkKeyType, Role};
use crate::gap::{DeviceInfo, SecurityRequirements, SecurityState};
use crate::hci::Status;
use crate::l2cap::{ChannelDirection, ChannelId};
use crate::sco::ScoLinkType;
use crate::sdp::{AttributeList, SdpError};
use crate::stack::InitStage;

/// An event produced by the stack for the application.
///
/// Events are drained with [`crate::Stack::poll_event`]. Payload-bearing
/// variants borrow stable internal storage; the lifetime on this type makes that
/// borrow explicit and prevents ingress methods from being called while an event
/// is alive.
#[derive(Clone, PartialEq, Eq, derive_more::Debug)]
#[non_exhaustive]
pub enum Event<'a> {
    /// Initialization completed and the controller is ready.
    Ready {
        /// Local BD_ADDR.
        bd_addr: BdAddr,
        /// Controller ACL payload limit reported by `Read Buffer Size`.
        acl_mtu: u16,
    },
    /// Initialization failed at the indicated stage.
    InitFailed {
        /// Stage that failed.
        stage: InitStage,
        /// Failure status. Host-internal failures use synthetic `HOST_*` values.
        status: Status,
    },
    /// A device was discovered or an existing cache entry was updated.
    DeviceDiscovered(DeviceInfo<'a>),
    /// An inquiry procedure completed.
    InquiryComplete {
        /// Completion status.
        status: Status,
    },
    /// A remote name request completed.
    ///
    /// A failed request has an empty `raw` slice and `name == None`.
    RemoteName {
        /// Remote address.
        addr: BdAddr,
        /// The name when it is valid UTF-8, truncated at the first NUL.
        name: Option<&'a str>,
        /// The raw name bytes, trimmed at the first NUL.
        raw: &'a [u8],
    },
    /// A remote device requested an ACL connection.
    ConnectionRequest {
        /// Remote address.
        addr: BdAddr,
        /// Remote Class of Device.
        cod: ClassOfDevice,
    },
    /// An ACL connection was established.
    Connected {
        /// Connection handle.
        handle: ConnHandle,
        /// Remote address.
        addr: BdAddr,
        /// Local role.
        role: Role,
    },
    /// An outbound or accepted connection failed.
    ConnectionFailed {
        /// Remote address.
        addr: BdAddr,
        /// Failure status.
        status: Status,
    },
    /// An ACL connection was released.
    Disconnected {
        /// Connection handle.
        handle: ConnHandle,
        /// Remote address.
        addr: BdAddr,
        /// Disconnect reason.
        reason: Status,
    },
    /// A remote device requested a synchronous connection.
    ///
    /// Reply with [`crate::Stack::accept_sco`] or
    /// [`crate::Stack::reject_sco`]. Incoming requests are only reported when
    /// [`crate::Stack::set_sco_acceptance`] enables them.
    ScoConnectionRequest {
        /// Remote address.
        addr: BdAddr,
        /// Requested link type.
        link_type: ScoLinkType,
    },
    /// A synchronous link was established.
    ScoConnected {
        /// SCO/eSCO connection handle.
        handle: ConnHandle,
        /// Owning ACL connection handle.
        acl_handle: ConnHandle,
        /// Remote address.
        addr: BdAddr,
        /// SCO or eSCO.
        link_type: ScoLinkType,
    },
    /// An outbound or accepted synchronous connection failed.
    ScoConnectionFailed {
        /// Remote address.
        addr: BdAddr,
        /// Failure status.
        status: Status,
    },
    /// A synchronous link was released.
    ScoDisconnected {
        /// SCO/eSCO connection handle.
        handle: ConnHandle,
        /// Disconnect reason.
        reason: Status,
    },
    /// A synchronous packet was received.
    ScoData {
        /// SCO/eSCO connection handle.
        handle: ConnHandle,
        /// HCI received packet status.
        packet_status: u8,
        /// Payload bytes, borrowed from the link RX buffer.
        data: &'a [u8],
    },
    /// The synchronous TX queue has room again.
    ScoTxReady {
        /// SCO/eSCO connection handle.
        handle: ConnHandle,
    },
    /// A received synchronous packet was dropped because the previous RX
    /// packet had not been consumed.
    ScoRxOverrun {
        /// SCO/eSCO connection handle.
        handle: ConnHandle,
    },
    /// The parameters of a synchronous link changed.
    ScoConnectionChanged {
        /// SCO/eSCO connection handle.
        handle: ConnHandle,
        /// Transmission interval in slots.
        transmission_interval: u8,
        /// Retransmission window in slots.
        retransmission_window: u8,
        /// Receive packet length in octets.
        rx_packet_length: u16,
        /// Transmit packet length in octets.
        tx_packet_length: u16,
    },
    /// Controller hardware error.
    HardwareError {
        /// Hardware error code.
        code: u8,
    },
    /// The controller's receive buffer overflowed.
    DataBufferOverflow {
        /// Link type value.
        link_type: u8,
    },
    /// An ACL packet was flushed.
    FlushOccurred {
        /// Connection handle.
        handle: ConnHandle,
    },
    /// A remote device requested a connection-oriented L2CAP channel.
    L2capChannelRequest {
        /// Connection handle.
        handle: ConnHandle,
        /// Local channel identifier allocated for the request.
        cid: ChannelId,
        /// Requested PSM.
        psm: u16,
    },
    /// An L2CAP channel completed configuration.
    L2capChannelOpened {
        /// Connection handle.
        handle: ConnHandle,
        /// Local channel identifier.
        cid: ChannelId,
        /// Channel PSM.
        psm: u16,
        /// Peer receive MTU.
        mtu: u16,
        /// Whether the local stack opened the channel or accepted it from the
        /// peer.
        direction: ChannelDirection,
    },
    /// A complete SDU was received on an open channel.
    L2capData {
        /// Connection handle.
        handle: ConnHandle,
        /// Local channel identifier.
        cid: ChannelId,
        /// SDU bytes, borrowed from the channel RX buffer.
        data: &'a [u8],
    },
    /// An L2CAP channel was closed.
    L2capChannelClosed {
        /// Connection handle.
        handle: ConnHandle,
        /// Local channel identifier.
        cid: ChannelId,
        /// Closure reason. Clean local or remote disconnects use
        /// [`Status::SUCCESS`]; timeouts and protocol errors use the
        /// corresponding status.
        reason: Status,
    },
    /// The channel TX buffer is free again.
    L2capTxReady {
        /// Local channel identifier.
        cid: ChannelId,
    },
    /// Incoming data was dropped because a channel or reassembly buffer was
    /// unavailable.
    RxOverrun {
        /// Connection handle.
        handle: ConnHandle,
        /// Channel identifier when it could be determined.
        cid: Option<ChannelId>,
    },
    /// The controller flushed ACL packets carrying ERTM frames.
    ///
    /// The affected transmit SDU was aborted; `first_seq` and `last_seq`
    /// identify the lost sequence range. The sequence numbers are never reused
    /// for the aborted SDU. The channel remains open and reports
    /// [`Self::L2capTxReady`] so the application can resend.
    L2capFlush {
        /// Connection handle.
        handle: ConnHandle,
        /// Local channel identifier.
        cid: ChannelId,
        /// First lost transmit sequence number.
        first_seq: u8,
        /// Last lost transmit sequence number.
        last_seq: u8,
    },
    /// The controller requests a link key for `addr`.
    ///
    /// Reply with [`crate::Stack::reply_link_key`] or
    /// [`crate::Stack::reject_pairing`].
    LinkKeyRequest {
        /// Remote address.
        addr: BdAddr,
    },
    /// The controller generated a link key.
    ///
    /// The application owns key persistence. The event never stores the key in
    /// the stack, and its `Debug` representation is redacted.
    LinkKeyNotification {
        /// Remote address.
        addr: BdAddr,
        /// Generated link key.
        key: LinkKey,
        /// Link key type.
        key_type: LinkKeyType,
    },
    /// A peer is attempting to pair and the application must decide.
    ///
    /// This is only emitted when [`crate::PairingAuthorization`] is
    /// [`crate::PairingAuthorization::AppDecision`]. The controller's prompt is
    /// held until the application calls [`crate::Stack::accept_pairing`] or
    /// [`crate::Stack::reject_pairing`], so accepting resumes the normal prompt
    /// sequence and rejecting aborts the bond.
    PairingRequest {
        /// Remote address.
        addr: BdAddr,
    },
    /// The controller requests the local Secure Simple Pairing IO capability.
    IoCapabilityRequest {
        /// Remote address.
        addr: BdAddr,
    },
    /// Numeric comparison confirmation is required.
    UserConfirmationRequest {
        /// Remote address.
        addr: BdAddr,
        /// Six-digit numeric value.
        numeric_value: u32,
    },
    /// A passkey must be entered for the peer.
    UserPasskeyRequest {
        /// Remote address.
        addr: BdAddr,
    },
    /// A passkey should be displayed to the user.
    ///
    /// The passkey is redacted from `Debug` output.
    UserPasskeyNotification {
        /// Remote address.
        addr: BdAddr,
        /// Passkey value.
        #[debug("{:?}", "***")]
        passkey: u32,
    },
    /// The controller requests a legacy PIN code.
    PinCodeRequest {
        /// Remote address.
        addr: BdAddr,
    },
    /// Authentication or Secure Simple Pairing completed.
    AuthenticationComplete {
        /// Connection handle when the link is known.
        handle: Option<ConnHandle>,
        /// Remote address.
        addr: BdAddr,
        /// Completion status.
        status: Status,
        /// The link's security state after the procedure.
        security: SecurityState,
    },
    /// Link encryption changed.
    EncryptionChanged {
        /// Connection handle.
        handle: ConnHandle,
        /// Whether encryption is now enabled.
        enabled: bool,
        /// Negotiated key size in octets, or zero when unknown.
        key_size: u8,
        /// The link's security state after the change.
        security: SecurityState,
    },
    /// An L2CAP service was blocked because the link does not meet its security
    /// requirements.
    ///
    /// The application may start authentication/encryption and retry. Deferred
    /// automatic acceptance is a later enhancement.
    SecurityRequired {
        /// Connection handle.
        handle: ConnHandle,
        /// Requested service PSM.
        psm: u16,
        /// Requirements that were not satisfied.
        requirements: SecurityRequirements,
    },
    /// A service record returned by an SDP client transaction.
    ///
    /// `attributes` is a sequence of attribute-ID/value pairs. For service
    /// search responses it is empty; the record handle is still reported.
    SdpServiceRecord {
        /// Connection handle.
        handle: ConnHandle,
        /// Service record handle.
        record_handle: u32,
        /// Attribute pairs, borrowed from the SDP client's response buffer.
        attributes: AttributeList<'a>,
    },
    /// An SDP transaction completed.
    SdpComplete {
        /// Connection handle.
        handle: ConnHandle,
        /// Total number of records reported by the transaction.
        total_records: u16,
    },
    /// An SDP response is partial and the application may call
    /// [`crate::Stack::sdp_continue`].
    SdpMore {
        /// Connection handle.
        handle: ConnHandle,
    },
    /// An SDP transaction failed.
    SdpError {
        /// Connection handle.
        handle: ConnHandle,
        /// Failure reason.
        error: SdpError,
    },
    /// A raw response received in response to [`crate::Stack::sdp_send_raw_pdu`].
    SdpRawResponse {
        /// Connection handle.
        handle: ConnHandle,
        /// Raw PDU bytes.
        data: &'a [u8],
    },
    /// The configured SDP server database is invalid and the server is
    /// disabled.
    SdpServerConfigError {
        /// Configuration error.
        error: SdpError,
    },
    /// Reserved for future payload-bearing variants.
    #[doc(hidden)]
    #[debug("__NonExhaustive")]
    __NonExhaustive(PhantomData<&'a ()>),
}
