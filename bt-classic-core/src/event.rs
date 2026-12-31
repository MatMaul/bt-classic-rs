//! Application-facing events.

use crate::hci::{EncryptionEnabled, PacketStatusFlag};
use crate::sco::ScoLinkType;
use crate::{
    gap::AssociationModel, gap::DeviceInfo, gap::SecurityRequestKind, gap::SecurityRequirements,
    gap::SecurityState,
};
use crate::{host::ConfigKind, host::InitStage};
use crate::{l2cap::ChannelDirection, l2cap::ChannelId, l2cap::OwnerId};
use crate::{sdp::AttributeList, sdp::SdpError};
use bt_core::addr::{BdAddr, ClassOfDevice, ConnHandle, LinkKey, LinkKeyType, Role};
use bt_core::hci::Status;

/// An event produced by the stack for the application.
///
/// Events are drained with [`crate::Host::poll_event`]. Payload-bearing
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
    /// A runtime configuration command completed.
    ///
    /// The setters return `Ok` once the command is queued. This event reports
    /// the controller's answer: [`Status::SUCCESS`] means the value was applied
    /// and cached; any other value, including [`Status::HOST_TIMEOUT`], means
    /// the cached configuration was left unchanged.
    ConfigChanged {
        /// Which configuration command completed.
        kind: ConfigKind,
        /// Controller status for that command.
        status: Status,
    },
    /// A device was discovered or an existing cache entry was updated.
    ///
    /// When `DeviceInfo::name_is_shortened` is set, the cached name came from a
    /// shortened EIR tag and a Remote Name Request is required for the full
    /// name.
    DeviceDiscovered(DeviceInfo<'a>),
    /// An inquiry procedure completed.
    InquiryComplete {
        /// Completion status.
        status: Status,
    },
    /// A remote name request completed (Vol 4 Part E §7.7.7).
    ///
    /// `status` is the controller's completion status, or [`Status::HOST_TIMEOUT`]
    /// when the host gave up waiting or cancelled the procedure. A successful
    /// request can still carry an empty name (`name == None` and an empty
    /// `raw`), so `status` is the only way to distinguish an empty name from a
    /// failed or timed-out request.
    RemoteName {
        /// Remote address.
        addr: BdAddr,
        /// Controller completion status, or [`Status::HOST_TIMEOUT`].
        status: Status,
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
        ///
        /// When the setup could have performed a role switch, this is the role
        /// requested or assumed at setup; the host queries `Role Discovery` and
        /// reports a different controller-confirmed role with a following
        /// [`Self::RoleChanged`].
        role: Role,
        /// Initial link-level encryption state from `Connection Complete`
        /// (Vol 4 Part E §7.7.3).
        ///
        /// `Connection Complete` only reports disabled (`0x00`) or enabled
        /// (`0x01`); it does not report a cipher mode, so this is
        /// [`EncryptionEnabled::Off`], [`EncryptionEnabled::On`], or
        /// [`EncryptionEnabled::Unknown`] for a reserved octet.
        encryption: EncryptionEnabled,
    },
    /// The controller reported the local role of an ACL connection
    /// (Vol 4 Part E §7.7.18).
    RoleChanged {
        /// Connection handle.
        handle: ConnHandle,
        /// Remote address.
        addr: BdAddr,
        /// Current local role.
        role: Role,
        /// Controller status for the role change.
        ///
        /// [`Status::SUCCESS`] reports a completed role change (or a completed
        /// role switch with no change); any other value reports a failed role
        /// change, with `role` still holding the link's current role.
        status: Status,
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
    /// Reply with [`crate::Host::accept_sco`] or
    /// [`crate::Host::reject_sco`]. Incoming requests are only reported when
    /// [`crate::Host::set_sco_acceptance`] enables them. An incoming SCO request
    /// on an AES-CCM link is rejected automatically with `Rejected due to
    /// Security Reasons` (Vol 4 Part E §7.1.28) and is not reported.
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
        packet_status: PacketStatusFlag,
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
    ///
    /// Reports the controller's `Synchronous Connection Changed` event. A
    /// failed reconfiguration reports a non-success `status`; the link state is
    /// left unchanged and the parameter fields report its current values.
    ScoConnectionChanged {
        /// SCO/eSCO connection handle.
        handle: ConnHandle,
        /// Completion status of the reconfiguration.
        status: Status,
        /// Transmission interval in slots.
        transmission_interval: u8,
        /// Retransmission window in slots.
        retransmission_window: u8,
        /// Receive packet length in octets.
        rx_packet_length: u16,
        /// Transmit packet length in octets.
        tx_packet_length: u16,
    },
    /// The controller changed the permitted packet types for a connection.
    ///
    /// Reports `HCI_Connection_Packet_Type_Changed` (Vol 4 Part E §7.7.29):
    /// completion or failure of [`crate::Host::change_sco_packet_type`] or an
    /// unsolicited controller change. On failure, `packet_type` preserves the
    /// controller-reported mask while the link state is left unchanged.
    ConnectionPacketTypeChanged {
        /// Connection handle.
        handle: ConnHandle,
        /// Completion status of the packet-type change.
        status: Status,
        /// Packet-type bitmask permitted on the connection.
        packet_type: u16,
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
    /// The controller flushed pending data for an ACL connection.
    ///
    /// Only data already submitted to the controller is covered; host-queued
    /// SDUs and unsent signaling PDUs remain queued.
    FlushOccurred {
        /// Connection handle.
        handle: ConnHandle,
    },
    /// A remote device requested a connection-oriented L2CAP channel.
    ///
    /// The stack has already answered the request with a `Pending` Connection
    /// Response and holds the channel until it is accepted or rejected.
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
    /// A peer-initiated reconfiguration of an open channel started.
    ///
    /// The peer sent an acceptable Configure Request on a channel that was
    /// already open (Vol 3 Part A §6.1.5 Table 6.7). Any SDU already accepted
    /// was completed first, the channel has moved back to CONFIG, and both
    /// directions are being renegotiated. New SDUs are refused until
    /// [`Self::L2capChannelReconfigured`].
    L2capChannelReconfiguring {
        /// Connection handle.
        handle: ConnHandle,
        /// Local channel identifier.
        cid: ChannelId,
        /// Peer receive MTU proposed by the reconfiguration request.
        mtu: u16,
    },
    /// A reconfiguration completed and the channel is open again.
    ///
    /// The negotiated MTU and mode are available through
    /// [`crate::Host::l2cap_channel`]. Unlike [`Self::L2capChannelOpened`], this
    /// does not start a new channel: it reports updated parameters for one that
    /// stayed the same.
    L2capChannelReconfigured {
        /// Connection handle.
        handle: ConnHandle,
        /// Local channel identifier.
        cid: ChannelId,
        /// Peer receive MTU after the reconfiguration.
        mtu: u16,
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
        /// Channel PSM.
        psm: u16,
        /// Direction of the channel.
        direction: ChannelDirection,
        /// Closure reason. Clean local or remote disconnects use
        /// [`Status::SUCCESS`]; timeouts and protocol errors use the
        /// corresponding status. A Basic-mode channel torn down because the
        /// application did not consume received SDUs uses
        /// [`Status::HOST_RX_OVERRUN`].
        reason: Status,
    },
    /// The channel TX buffer is free again.
    L2capTxReady {
        /// Local channel identifier.
        cid: ChannelId,
    },
    /// A complete incoming SDU was dropped because the channel or reassembly
    /// buffer was unavailable.
    ///
    /// Basic-mode channels buffer a single received SDU. While the application
    /// has not consumed it, further complete SDUs are dropped and reported here;
    /// Basic mode has no L2CAP flow control to apply back-pressure to the peer.
    /// After [`crate::RX_OVERRUN_LIMIT`] consecutive overruns the channel is
    /// closed and [`Self::L2capChannelClosed`] reports
    /// [`Status::HOST_RX_OVERRUN`] (Vol 3 Part A §7.6). The count is reset when
    /// the buffered SDU is consumed.
    RxOverrun {
        /// Connection handle.
        handle: ConnHandle,
        /// Channel identifier when it could be determined.
        cid: Option<ChannelId>,
    },
    /// A reliable Basic-mode L2CAP channel received a PDU whose length did not
    /// match its L2CAP header and discarded it (Vol 3 Part A §7.2.2).
    ///
    /// The channel stays open, but a PDU was lost and the channel is no longer
    /// reliable. Further invalid lengths do not repeat this event; the state is
    /// also visible through [`crate::l2cap::ChannelInfo::unreliable`].
    L2capChannelUnreliable {
        /// Connection handle.
        handle: ConnHandle,
        /// Local channel identifier.
        cid: ChannelId,
    },
    /// The controller flushed ACL packets carrying ERTM frames.
    ///
    /// `first_seq` and `last_seq` identify the affected unacknowledged range.
    /// The transmit SDU is retained: the unacknowledged frames are retransmitted
    /// with their original sequence numbers (§8.3.1.1, §8.6.2.1), so
    /// [`Self::L2capTxReady`] is not reported. If retransmitting would exceed
    /// `MaxTransmit`, the channel is closed instead.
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
    /// Reply with [`crate::Host::reply_link_key`] or
    /// [`crate::Host::reject_pairing`].
    LinkKeyRequest {
        /// Remote address.
        addr: BdAddr,
        /// Whether the remote device supports Secure Simple Pairing, from its
        /// LMP feature bits (Vol 3 Part C §5.2.2.8), or `None` when unknown.
        ///
        /// Table 5.8 uses a separate link-key column for legacy peers, so the
        /// stored-key sufficiency check depends on it.
        remote_supports_ssp: Option<bool>,
    },
    /// The controller generated a link key.
    ///
    /// The application owns key persistence. The event never stores the key in
    /// the stack, and its `Debug` representation is redacted.
    LinkKeyNotification {
        /// Connection handle when the link is known.
        handle: Option<ConnHandle>,
        /// Remote address.
        addr: BdAddr,
        /// Generated link key.
        key: LinkKey,
        /// Link key type.
        key_type: LinkKeyType,
        /// Whether either side requested bonding for this pairing.
        ///
        /// A non-bonded key may be discarded at any time (Vol 3 Part C
        /// §5.2.2.3 Table 5.2); a bonded key should be retained by the
        /// application.
        bonded: bool,
        /// The link's security state after recording the key and its type.
        ///
        /// A `Link Key Notification` can arrive without a following
        /// `Authentication Complete` or `Encryption Change` (for example on
        /// the responder or during a controller-initiated link-key change),
        /// so carrying the snapshot lets `SecurityManager` refresh readiness
        /// from the new key.
        security: SecurityState,
    },
    /// The controller reported an unusable link key that the host rejected.
    ///
    /// An all-zero (NULL) link key is not a usable secret: reporting one means
    /// the controller is malfunctioning or has been forced into the BR/EDR
    /// PIN-pairing downgrade of CVE-2020-26555. The host does not record a bond,
    /// does not hand the key to the application, and disconnects the link with
    /// `Authentication Failure`, matching Linux. The following
    /// [`Self::Disconnected`] carries the same reason.
    LinkKeyRejected {
        /// Connection handle when the link is known.
        handle: Option<ConnHandle>,
        /// Remote address.
        addr: BdAddr,
        /// Link key type reported with the rejected key.
        key_type: LinkKeyType,
    },
    /// A peer is attempting to pair and the application must decide.
    ///
    /// This is only emitted when [`crate::PairingAuthorization`] is
    /// [`crate::PairingAuthorization::AppDecision`]. The controller's prompt is
    /// held until the application calls [`crate::Host::accept_pairing`] or
    /// [`crate::Host::reject_pairing`], so accepting resumes the normal prompt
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
    /// The controller needs the remote device's OOB Hash C and Randomizer R
    /// (Vol 4 Part E §7.7.44).
    ///
    /// This is only emitted when no static entry for `addr` exists in
    /// [`crate::SecurityConfig::oob_data`] but the host advertised OOB data to
    /// the peer, for example through [`crate::SecurityConfig::oob_data_present`].
    /// Reply with [`crate::Host::reply_oob_data`], or reject with
    /// [`crate::Host::reject_pairing`] so the controller falls back to normal
    /// pairing.
    RemoteOobDataRequest {
        /// Remote address.
        addr: BdAddr,
    },
    /// The controller requests a legacy PIN code.
    PinCodeRequest {
        /// Remote address.
        addr: BdAddr,
    },
    /// Secure Simple Pairing completed (HCI `Simple Pairing Complete`).
    ///
    /// This ends SSP phases 1-4 and is distinct from
    /// [`Self::AuthenticationComplete`], which reports the HCI `Authentication
    /// Complete` event. A `Link Key Notification` and, on the initiator,
    /// `AuthenticationComplete` can follow a successful pairing.
    SimplePairingComplete {
        /// Connection handle when the link is known.
        handle: Option<ConnHandle>,
        /// Remote address.
        addr: BdAddr,
        /// Completion status.
        status: Status,
        /// The link's security state after the pairing phase.
        security: SecurityState,
    },
    /// Authentication completed (HCI `Authentication Complete`).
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
        /// Completion status of the encryption change or request.
        ///
        /// A failed `Encryption Change` event, a rejected `Set Connection
        /// Encryption` command, or a security timeout reports the failure here
        /// while `encryption` keeps the link's previous state.
        status: Status,
        /// Current `Encryption_Enabled` value.
        encryption: EncryptionEnabled,
        /// Negotiated key size in octets, or `None` when unknown.
        ///
        /// A v1 event or a `Connection Complete` reports no key size, so the
        /// follow-up `Read Encryption Key Size` completion carries the resolved
        /// size here.
        key_size: Option<u8>,
        /// The link's security state after the change.
        ///
        /// A failed `Read Encryption Key Size` query also reports its failure
        /// through this event with the status that failed the query and the
        /// key size left unknown (`None`).
        security: SecurityState,
    },
    /// An L2CAP service is waiting for link security.
    ///
    /// An inbound connection request that could not be satisfied by the link's
    /// current [`SecurityState`] is held with a `Pending` Connection Response
    /// (Vol 3 Part C §5.2.2.2). The application should start
    /// authentication/encryption; once the state satisfies the policy the stack
    /// sends the final Connection Response and either accepts the channel or
    /// reports it through [`Event::L2capChannelRequest`]. If authentication or
    /// pairing fails, the stack sends a `Security Block` response instead.
    SecurityRequired {
        /// Connection handle.
        handle: ConnHandle,
        /// Remote address of the link.
        addr: BdAddr,
        /// Requested service PSM.
        psm: u16,
        /// Requirements that were not satisfied.
        requirements: SecurityRequirements,
    },
    /// The generated link key does not match the association model implied by
    /// the peer's IO capability/OOB data, or does not satisfy the locally
    /// requested MITM protection.
    ///
    /// The key is still reported through [`Self::LinkKeyNotification`] because
    /// the application owns key persistence. The host keeps
    /// [`SecurityState::authenticated`] and [`SecurityState::mitm_protected`]
    /// clear, so a service requiring them remains blocked. This is the
    /// host-side check required by Vol 3 Part C §5.2.2.6 and Vol 4 Part E
    /// §7.1.29; the controller cannot be asked to withdraw a key it already
    /// generated.
    SecurityMismatch {
        /// Connection handle, when the link is known.
        handle: Option<ConnHandle>,
        /// Remote address.
        addr: BdAddr,
        /// Association model implied by both sides' IO capability/OOB data,
        /// when it could be determined.
        expected: Option<AssociationModel>,
        /// Key type reported by the controller.
        key_type: LinkKeyType,
    },
    /// A security reply could not be delivered to the controller.
    ///
    /// The controller rejected the reply command with a `Command Status` error,
    /// or the reply was dropped or timed out before it reached the controller
    /// (for example because the link was torn down). When the pairing prompt is
    /// still outstanding (Vol 4 Part E
    /// §7.7.15/§7.7.22/§7.7.23/§7.7.40-§7.7.44), it is kept and the
    /// application may call the corresponding `reply_*` / `reject_pairing`
    /// method again to retry it.
    SecurityReplyFailed {
        /// Remote address.
        addr: BdAddr,
        /// Kind of controller prompt that could not be answered.
        kind: SecurityRequestKind,
        /// Failure status reported by the controller (or a host-synthesized
        /// status such as `HOST_TIMEOUT`).
        status: Status,
        /// Whether the controller prompt is still outstanding and can be
        /// answered again.
        ///
        /// `false` when the prompt expired or was cleared (for example on
        /// disconnect); `true` when only the reply command failed and the
        /// prompt remains available for a retry.
        prompt_available: bool,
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
    /// [`crate::Host::sdp_continue`].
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
    /// A raw response received in response to [`crate::Host::sdp_send_raw_pdu`].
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
}

/// An application event together with the facade that owns it.
///
/// The core stamps channel-scoped L2CAP events with the [`OwnerId`] assigned
/// to their PSM or channel, and SDP client and SDP-channel events with the
/// owner of their transaction. Link, GAP, SCO, and other broadcast events have
/// no owner. Use [`crate::dispatch`] to deliver a routed event to the facades
/// that should see it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct RoutedEvent<'a> {
    /// The event.
    pub event: Event<'a>,
    /// The owning facade, or `None` for a broadcast event.
    pub owner: Option<OwnerId>,
}

impl<'a> RoutedEvent<'a> {
    /// Creates a routed event.
    #[must_use]
    pub const fn new(event: Event<'a>, owner: Option<OwnerId>) -> Self {
        Self { event, owner }
    }

    /// Returns whether this event should be delivered to `owner`.
    ///
    /// A broadcast event is delivered to every facade; an owned event is
    /// delivered only to the facade with the matching owner.
    #[must_use]
    pub fn is_for(&self, owner: OwnerId) -> bool {
        self.owner.is_none_or(|event_owner| event_owner == owner)
    }
}

impl<'a> Event<'a> {
    /// Returns the L2CAP channel event this event carries, if any.
    ///
    /// Profiles that drive L2CAP channels match on this instead of re-deriving
    /// the same subset from [`Event`] themselves.
    pub fn l2cap(&self) -> Option<L2capEvent<'a>> {
        Some(match self {
            Self::L2capChannelRequest { handle, cid, psm } => L2capEvent::Request {
                handle: *handle,
                cid: *cid,
                psm: *psm,
            },
            Self::L2capChannelOpened {
                handle,
                cid,
                psm,
                mtu,
                direction,
            } => L2capEvent::Opened {
                handle: *handle,
                cid: *cid,
                psm: *psm,
                mtu: *mtu,
                direction: *direction,
            },
            Self::L2capData { handle, cid, data } => L2capEvent::Data {
                handle: *handle,
                cid: *cid,
                data,
            },
            Self::L2capChannelClosed {
                handle,
                cid,
                psm,
                direction,
                reason,
            } => L2capEvent::Closed {
                handle: *handle,
                cid: *cid,
                psm: *psm,
                direction: *direction,
                reason: *reason,
            },
            Self::L2capTxReady { cid } => L2capEvent::TxReady { cid: *cid },
            _ => return None,
        })
    }

    /// Returns the SDP client event this event carries, if any.
    pub fn sdp(&self) -> Option<SdpEvent<'a>> {
        Some(match self {
            Self::SdpServiceRecord {
                handle,
                record_handle,
                attributes,
            } => SdpEvent::ServiceRecord {
                handle: *handle,
                record_handle: *record_handle,
                attributes: *attributes,
            },
            Self::SdpComplete {
                handle,
                total_records,
            } => SdpEvent::Complete {
                handle: *handle,
                total_records: *total_records,
            },
            Self::SdpMore { handle } => SdpEvent::More { handle: *handle },
            Self::SdpError { handle, error } => SdpEvent::Error {
                handle: *handle,
                error: *error,
            },
            _ => return None,
        })
    }

    /// Returns the link-level event this event carries, if any.
    ///
    /// Authentication, link key, and encryption changes all collapse onto
    /// [`LinkEvent::SecurityState`]. A result that is not tied to a known link
    /// handle carries no link to update and returns `None`.
    pub fn link(&self) -> Option<LinkEvent> {
        Some(match self {
            Self::Connected { handle, addr, .. } => LinkEvent::Connected {
                handle: *handle,
                addr: *addr,
            },
            Self::Disconnected { handle, reason, .. } => LinkEvent::Disconnected {
                handle: *handle,
                reason: *reason,
            },
            Self::EncryptionChanged {
                handle, security, ..
            } => LinkEvent::SecurityState {
                handle: *handle,
                state: *security,
            },
            Self::SimplePairingComplete {
                handle: Some(handle),
                security,
                ..
            }
            | Self::AuthenticationComplete {
                handle: Some(handle),
                security,
                ..
            }
            | Self::LinkKeyNotification {
                handle: Some(handle),
                security,
                ..
            } => LinkEvent::SecurityState {
                handle: *handle,
                state: *security,
            },
            Self::SecurityRequired {
                handle,
                requirements,
                ..
            } => LinkEvent::SecurityRequired {
                handle: *handle,
                requirements: *requirements,
            },
            _ => return None,
        })
    }
}

/// An L2CAP channel event a profile consumes.
///
/// This is the stable subset of [`Event`] that every L2CAP-based profile
/// reacts to. Obtain one with [`Event::l2cap`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum L2capEvent<'a> {
    /// A remote device requested a connection-oriented channel.
    Request {
        /// Connection handle.
        handle: ConnHandle,
        /// Local channel identifier allocated for the request.
        cid: ChannelId,
        /// Requested PSM.
        psm: u16,
    },
    /// An L2CAP channel completed configuration.
    Opened {
        /// Connection handle.
        handle: ConnHandle,
        /// Local channel identifier.
        cid: ChannelId,
        /// Channel PSM.
        psm: u16,
        /// Peer receive MTU.
        mtu: u16,
        /// Direction of the channel.
        direction: ChannelDirection,
    },
    /// A complete SDU was received on an open channel.
    Data {
        /// Connection handle.
        handle: ConnHandle,
        /// Local channel identifier.
        cid: ChannelId,
        /// SDU bytes.
        data: &'a [u8],
    },
    /// An L2CAP channel was closed.
    Closed {
        /// Connection handle.
        handle: ConnHandle,
        /// Local channel identifier.
        cid: ChannelId,
        /// Channel PSM.
        psm: u16,
        /// Direction of the channel.
        direction: ChannelDirection,
        /// Closure reason.
        reason: Status,
    },
    /// The channel TX buffer is free again.
    TxReady {
        /// Local channel identifier.
        cid: ChannelId,
    },
}

/// An SDP client event a profile consumes.
///
/// Obtain one with [`Event::sdp`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum SdpEvent<'a> {
    /// A service record was returned by an SDP client transaction.
    ServiceRecord {
        /// Connection handle.
        handle: ConnHandle,
        /// Service record handle.
        record_handle: u32,
        /// Attribute pairs.
        attributes: AttributeList<'a>,
    },
    /// An SDP transaction completed.
    Complete {
        /// Connection handle.
        handle: ConnHandle,
        /// Total number of records reported.
        total_records: u16,
    },
    /// An SDP response is partial.
    More {
        /// Connection handle.
        handle: ConnHandle,
    },
    /// An SDP transaction failed.
    Error {
        /// Connection handle.
        handle: ConnHandle,
        /// Failure reason.
        error: SdpError,
    },
}

/// A link-level event a profile consumes.
///
/// Obtain one with [`Event::link`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum LinkEvent {
    /// An ACL connection was established.
    Connected {
        /// Connection handle.
        handle: ConnHandle,
        /// Remote address.
        addr: BdAddr,
    },
    /// An ACL connection was released.
    Disconnected {
        /// Connection handle.
        handle: ConnHandle,
        /// Disconnect reason.
        reason: Status,
    },
    /// The link security state after an authentication, link key, or encryption
    /// change.
    SecurityState {
        /// Connection handle.
        handle: ConnHandle,
        /// Current security state.
        state: SecurityState,
    },
    /// A service was blocked because the link does not meet its requirements.
    SecurityRequired {
        /// Connection handle.
        handle: ConnHandle,
        /// Missing requirements.
        requirements: SecurityRequirements,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    const HANDLE: ConnHandle = match ConnHandle::new(0x0001) {
        Some(handle) => handle,
        None => panic!("constant handle must fit"),
    };

    fn cid(raw: u16) -> ChannelId {
        ChannelId::new(raw).unwrap()
    }

    #[test]
    fn l2cap_accessor_covers_the_channel_lifecycle() {
        let cid = cid(0x40);
        assert!(matches!(
            Event::L2capChannelRequest {
                handle: HANDLE,
                cid,
                psm: 0x19,
            }
            .l2cap(),
            Some(L2capEvent::Request { handle, cid: got, psm: 0x19 })
                if handle == HANDLE && got == cid
        ));
        assert!(matches!(
            Event::L2capChannelOpened {
                handle: HANDLE,
                cid,
                psm: 0x19,
                mtu: 672,
                direction: ChannelDirection::Outbound,
            }
            .l2cap(),
            Some(L2capEvent::Opened {
                handle,
                cid: got,
                mtu: 672,
                direction: ChannelDirection::Outbound,
                ..
            }) if handle == HANDLE && got == cid
        ));
        let data = [1u8, 2, 3];
        assert!(matches!(
            Event::L2capData {
                handle: HANDLE,
                cid,
                data: &data,
            }
            .l2cap(),
            Some(L2capEvent::Data { data: got, .. }) if got == data.as_slice()
        ));
        assert!(matches!(
            Event::L2capChannelClosed {
                handle: HANDLE,
                cid,
                psm: 0x0019,
                direction: ChannelDirection::Outbound,
                reason: Status::SUCCESS,
            }
            .l2cap(),
            Some(L2capEvent::Closed {
                psm: 0x0019,
                direction: ChannelDirection::Outbound,
                reason: Status::SUCCESS,
                ..
            })
        ));
        assert!(matches!(
            Event::L2capTxReady { cid }.l2cap(),
            Some(L2capEvent::TxReady { cid: got }) if got == cid
        ));
        assert!(
            Event::Ready {
                bd_addr: BdAddr::NULL,
                acl_mtu: 64,
            }
            .l2cap()
            .is_none()
        );
    }

    #[test]
    fn sdp_accessor_covers_the_client_transaction() {
        let attributes = AttributeList::new(&[]);
        assert!(matches!(
            Event::SdpServiceRecord {
                handle: HANDLE,
                record_handle: 0x1_0000,
                attributes,
            }
            .sdp(),
            Some(SdpEvent::ServiceRecord {
                handle,
                record_handle: 0x1_0000,
                ..
            }) if handle == HANDLE
        ));
        assert!(matches!(
            Event::SdpComplete {
                handle: HANDLE,
                total_records: 2,
            }
            .sdp(),
            Some(SdpEvent::Complete {
                total_records: 2,
                ..
            })
        ));
        assert!(matches!(
            Event::SdpMore { handle: HANDLE }.sdp(),
            Some(SdpEvent::More { .. })
        ));
        assert!(matches!(
            Event::SdpError {
                handle: HANDLE,
                error: SdpError::Malformed,
            }
            .sdp(),
            Some(SdpEvent::Error {
                error: SdpError::Malformed,
                ..
            })
        ));
    }

    #[test]
    fn link_accessor_collapses_authentication_and_encryption() {
        let security = SecurityState {
            authenticated: true,
            ..SecurityState::NONE
        };
        assert!(matches!(
            Event::AuthenticationComplete {
                handle: Some(HANDLE),
                addr: BdAddr::NULL,
                status: Status::SUCCESS,
                security,
            }
            .link(),
            Some(LinkEvent::SecurityState { handle, state }) if handle == HANDLE && state == security
        ));
        assert!(matches!(
            Event::SimplePairingComplete {
                handle: Some(HANDLE),
                addr: BdAddr::NULL,
                status: Status::SUCCESS,
                security,
            }
            .link(),
            Some(LinkEvent::SecurityState { handle, state }) if handle == HANDLE && state == security
        ));
        assert!(matches!(
            Event::EncryptionChanged {
                handle: HANDLE,
                status: Status::SUCCESS,
                encryption: EncryptionEnabled::OnAesCcm,
                key_size: Some(16),
                security,
            }
            .link(),
            Some(LinkEvent::SecurityState { handle, state }) if handle == HANDLE && state == security
        ));
        assert!(matches!(
            Event::LinkKeyNotification {
                handle: Some(HANDLE),
                addr: BdAddr::NULL,
                key: LinkKey::new([0x5a; 16]),
                key_type: LinkKeyType::UnauthenticatedCombinationP256,
                bonded: true,
                security,
            }
            .link(),
            Some(LinkEvent::SecurityState { handle, state }) if handle == HANDLE && state == security
        ));
        // An authentication result with no link handle cannot update a link.
        assert!(
            Event::AuthenticationComplete {
                handle: None,
                addr: BdAddr::NULL,
                status: Status::SUCCESS,
                security,
            }
            .link()
            .is_none()
        );
        assert!(matches!(
            Event::Connected {
                handle: HANDLE,
                addr: BdAddr::NULL,
                role: Role::Central,
                encryption: EncryptionEnabled::Off,
            }
            .link(),
            Some(LinkEvent::Connected { handle, .. }) if handle == HANDLE
        ));
        assert!(matches!(
            Event::Disconnected {
                handle: HANDLE,
                addr: BdAddr::NULL,
                reason: Status::SUCCESS,
            }
            .link(),
            Some(LinkEvent::Disconnected { handle, reason: Status::SUCCESS })
                if handle == HANDLE
        ));
        assert!(matches!(
            Event::SecurityRequired {
                handle: HANDLE,
                addr: BdAddr::NULL,
                psm: 0x19,
                requirements: SecurityRequirements::NONE,
            }
            .link(),
            Some(LinkEvent::SecurityRequired { handle, .. }) if handle == HANDLE
        ));
    }
}
