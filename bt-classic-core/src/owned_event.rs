//! Owned snapshots of application events.
//!
//! [`Event`] borrows the stack's internal storage, so it cannot outlive the
//! borrow of the stack. [`OwnedEvent`] copies the payloads into `alloc`
//! containers, which lets an application buffer events, forward them to another
//! task, or store them in a test harness. Use [`Event::into_owned`] to build
//! one.
//!
//! This module is only available with the `alloc` feature.

use alloc::{string::String, vec::Vec};

use crate::event::Event;
use crate::hci::{EncryptionEnabled, PacketStatusFlag};
use crate::sco::ScoLinkType;
use crate::{
    gap::AssociationModel, gap::DeviceInfo, gap::SecurityRequestKind, gap::SecurityRequirements,
    gap::SecurityState,
};
use crate::{host::ConfigKind, host::InitStage};
use crate::{l2cap::ChannelDirection, l2cap::ChannelId};
use crate::{sdp::AttributeList, sdp::SdpError};
use bt_core::Eir;
use bt_core::addr::{BdAddr, ClassOfDevice, ConnHandle, LinkKey, LinkKeyType, Role};
use bt_core::hci::Status;
use bt_core::time::Instant;

/// An owned snapshot of a [`DeviceInfo`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnedDeviceInfo {
    /// Device address.
    pub addr: BdAddr,
    /// Last reported Class of Device.
    pub class_of_device: ClassOfDevice,
    /// Last reported RSSI, if available.
    pub rssi: Option<i8>,
    /// Last reported page scan repetition mode.
    pub page_scan_repetition_mode: u8,
    /// Last reported clock offset.
    pub clock_offset: u16,
    /// Cached name, if it is valid UTF-8.
    pub name: Option<String>,
    /// Whether the stored name was truncated to fit the cache.
    ///
    /// This only reports cache truncation; see
    /// [`OwnedDeviceInfo::name_is_shortened`] for a peer-shortened name.
    pub name_truncated: bool,
    /// Whether the current name came from a shortened EIR local-name tag.
    ///
    /// When `true`, a Remote Name Request is required to obtain the full name.
    pub name_is_shortened: bool,
    /// Raw EIR data, if a later inquiry result provided it.
    pub eir: Option<Vec<u8>>,
    /// Time of the most recent inquiry result for this device.
    pub last_seen: Instant,
}

impl OwnedDeviceInfo {
    /// Parses the cached raw EIR bytes.
    #[must_use]
    pub fn eir(&self) -> Option<Eir<'_>> {
        self.eir.as_deref().map(Eir::new)
    }
}

/// An owned snapshot of an [`Event`].
///
/// This mirrors [`Event`] with `alloc` payloads.
#[derive(Clone, PartialEq, Eq, derive_more::Debug)]
pub enum OwnedEvent {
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
        /// Failure status.
        status: Status,
    },
    /// A runtime configuration command completed.
    ConfigChanged {
        /// Which configuration command completed.
        kind: ConfigKind,
        /// Controller status for that command.
        status: Status,
    },
    /// A device was discovered or an existing cache entry was updated.
    DeviceDiscovered(OwnedDeviceInfo),
    /// An inquiry procedure completed.
    InquiryComplete {
        /// Completion status.
        status: Status,
    },
    /// A remote name request completed.
    RemoteName {
        /// Remote address.
        addr: BdAddr,
        /// Controller completion status, or `HOST_TIMEOUT`.
        status: Status,
        /// The name when it is valid UTF-8, truncated at the first NUL.
        name: Option<String>,
        /// The raw name bytes, trimmed at the first NUL.
        raw: Vec<u8>,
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
        /// Initial link-level encryption state from `Connection Complete`.
        encryption: EncryptionEnabled,
    },
    /// The controller reported the local role of an ACL connection.
    RoleChanged {
        /// Connection handle.
        handle: ConnHandle,
        /// Remote address.
        addr: BdAddr,
        /// Current local role.
        role: Role,
        /// Controller status for the role change.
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
        /// Payload bytes.
        data: Vec<u8>,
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
    /// A peer-initiated reconfiguration of an open channel started.
    L2capChannelReconfiguring {
        /// Connection handle.
        handle: ConnHandle,
        /// Local channel identifier.
        cid: ChannelId,
        /// Peer receive MTU proposed by the reconfiguration request.
        mtu: u16,
    },
    /// A reconfiguration completed and the channel is open again.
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
        /// SDU bytes.
        data: Vec<u8>,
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
        /// Closure reason.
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
    /// A reliable Basic-mode L2CAP channel discarded a length-inconsistent PDU
    /// and is no longer reliable.
    L2capChannelUnreliable {
        /// Connection handle.
        handle: ConnHandle,
        /// Local channel identifier.
        cid: ChannelId,
    },
    /// The controller flushed ACL packets carrying ERTM frames.
    ///
    /// The affected unacknowledged frames are retransmitted with their original
    /// sequence numbers; the transmit SDU is not released.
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
    LinkKeyRequest {
        /// Remote address.
        addr: BdAddr,
        /// Whether the remote device supports Secure Simple Pairing, from its
        /// LMP feature bits (Vol 3 Part C §5.2.2.8), or `None` when unknown.
        remote_supports_ssp: Option<bool>,
    },
    /// The controller generated a link key.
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
        bonded: bool,
        /// The link's security state after recording the key and its type.
        security: SecurityState,
    },
    /// The controller reported an unusable link key that the host rejected.
    LinkKeyRejected {
        /// Connection handle when the link is known.
        handle: Option<ConnHandle>,
        /// Remote address.
        addr: BdAddr,
        /// Link key type reported with the rejected key.
        key_type: LinkKeyType,
    },
    /// A peer is attempting to pair and the application must decide.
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
    UserPasskeyNotification {
        /// Remote address.
        addr: BdAddr,
        /// Passkey value.
        #[debug("{:?}", "***")]
        passkey: u32,
    },
    /// The controller needs the remote device's OOB Hash C and Randomizer R.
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
        status: Status,
        /// Current `Encryption_Enabled` value.
        encryption: EncryptionEnabled,
        /// Negotiated key size in octets, or `None` when unknown.
        key_size: Option<u8>,
        /// The link's security state after the change.
        security: SecurityState,
    },
    /// An L2CAP service was blocked because the link does not meet its security
    /// requirements.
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
    SecurityMismatch {
        /// Connection handle, when the link is known.
        handle: Option<ConnHandle>,
        /// Remote address.
        addr: BdAddr,
        /// Association model implied by the recorded SSP parameters.
        expected: Option<AssociationModel>,
        /// Key type reported by the controller.
        key_type: LinkKeyType,
    },
    /// A security reply could not be delivered to the controller.
    SecurityReplyFailed {
        /// Remote address.
        addr: BdAddr,
        /// Kind of controller prompt that could not be answered.
        kind: SecurityRequestKind,
        /// Failure status reported by the controller (or `HOST_TIMEOUT`).
        status: Status,
        /// Whether the controller prompt is still outstanding.
        prompt_available: bool,
    },
    /// A service record returned by an SDP client transaction.
    SdpServiceRecord {
        /// Connection handle.
        handle: ConnHandle,
        /// Service record handle.
        record_handle: u32,
        /// Raw attribute sequence payload.
        attributes: Vec<u8>,
    },
    /// An SDP transaction completed.
    SdpComplete {
        /// Connection handle.
        handle: ConnHandle,
        /// Total number of records reported by the transaction.
        total_records: u16,
    },
    /// An SDP response is partial and the application may continue it.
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
    /// A raw response received in response to a raw SDP request.
    SdpRawResponse {
        /// Connection handle.
        handle: ConnHandle,
        /// Raw PDU bytes.
        data: Vec<u8>,
    },
    /// The configured SDP server database is invalid and the server is
    /// disabled.
    SdpServerConfigError {
        /// Configuration error.
        error: SdpError,
    },
}

impl OwnedEvent {
    /// Parses the attribute list of an [`Self::SdpServiceRecord`] event.
    #[must_use]
    pub fn sdp_attributes(&self) -> Option<AttributeList<'_>> {
        match self {
            Self::SdpServiceRecord { attributes, .. } => Some(AttributeList::new(attributes)),
            _ => None,
        }
    }
}

impl Event<'_> {
    /// Copies this event and its borrowed payloads into an [`OwnedEvent`].
    #[must_use]
    pub fn into_owned(self) -> OwnedEvent {
        match self {
            Self::Ready { bd_addr, acl_mtu } => OwnedEvent::Ready { bd_addr, acl_mtu },
            Self::InitFailed { stage, status } => OwnedEvent::InitFailed { stage, status },
            Self::ConfigChanged { kind, status } => OwnedEvent::ConfigChanged { kind, status },
            Self::DeviceDiscovered(info) => {
                OwnedEvent::DeviceDiscovered(OwnedDeviceInfo::from(info))
            }
            Self::InquiryComplete { status } => OwnedEvent::InquiryComplete { status },
            Self::RemoteName {
                addr,
                status,
                name,
                raw,
            } => OwnedEvent::RemoteName {
                addr,
                status,
                name: name.map(String::from),
                raw: raw.to_vec(),
            },
            Self::ConnectionRequest { addr, cod } => OwnedEvent::ConnectionRequest { addr, cod },
            Self::Connected {
                handle,
                addr,
                role,
                encryption,
            } => OwnedEvent::Connected {
                handle,
                addr,
                role,
                encryption,
            },
            Self::RoleChanged {
                handle,
                addr,
                role,
                status,
            } => OwnedEvent::RoleChanged {
                handle,
                addr,
                role,
                status,
            },
            Self::ConnectionFailed { addr, status } => {
                OwnedEvent::ConnectionFailed { addr, status }
            }
            Self::Disconnected {
                handle,
                addr,
                reason,
            } => OwnedEvent::Disconnected {
                handle,
                addr,
                reason,
            },
            Self::ScoConnectionRequest { addr, link_type } => {
                OwnedEvent::ScoConnectionRequest { addr, link_type }
            }
            Self::ScoConnected {
                handle,
                acl_handle,
                addr,
                link_type,
            } => OwnedEvent::ScoConnected {
                handle,
                acl_handle,
                addr,
                link_type,
            },
            Self::ScoConnectionFailed { addr, status } => {
                OwnedEvent::ScoConnectionFailed { addr, status }
            }
            Self::ScoDisconnected { handle, reason } => {
                OwnedEvent::ScoDisconnected { handle, reason }
            }
            Self::ScoData {
                handle,
                packet_status,
                data,
            } => OwnedEvent::ScoData {
                handle,
                packet_status,
                data: data.to_vec(),
            },
            Self::ScoTxReady { handle } => OwnedEvent::ScoTxReady { handle },
            Self::ScoRxOverrun { handle } => OwnedEvent::ScoRxOverrun { handle },
            Self::ScoConnectionChanged {
                handle,
                status,
                transmission_interval,
                retransmission_window,
                rx_packet_length,
                tx_packet_length,
            } => OwnedEvent::ScoConnectionChanged {
                handle,
                status,
                transmission_interval,
                retransmission_window,
                rx_packet_length,
                tx_packet_length,
            },
            Self::ConnectionPacketTypeChanged {
                handle,
                status,
                packet_type,
            } => OwnedEvent::ConnectionPacketTypeChanged {
                handle,
                status,
                packet_type,
            },
            Self::HardwareError { code } => OwnedEvent::HardwareError { code },
            Self::DataBufferOverflow { link_type } => OwnedEvent::DataBufferOverflow { link_type },
            Self::FlushOccurred { handle } => OwnedEvent::FlushOccurred { handle },
            Self::L2capChannelRequest { handle, cid, psm } => {
                OwnedEvent::L2capChannelRequest { handle, cid, psm }
            }
            Self::L2capChannelOpened {
                handle,
                cid,
                psm,
                mtu,
                direction,
            } => OwnedEvent::L2capChannelOpened {
                handle,
                cid,
                psm,
                mtu,
                direction,
            },
            Self::L2capChannelReconfiguring { handle, cid, mtu } => {
                OwnedEvent::L2capChannelReconfiguring { handle, cid, mtu }
            }
            Self::L2capChannelReconfigured { handle, cid, mtu } => {
                OwnedEvent::L2capChannelReconfigured { handle, cid, mtu }
            }
            Self::L2capData { handle, cid, data } => OwnedEvent::L2capData {
                handle,
                cid,
                data: data.to_vec(),
            },
            Self::L2capChannelClosed {
                handle,
                cid,
                psm,
                direction,
                reason,
            } => OwnedEvent::L2capChannelClosed {
                handle,
                cid,
                psm,
                direction,
                reason,
            },
            Self::L2capTxReady { cid } => OwnedEvent::L2capTxReady { cid },
            Self::RxOverrun { handle, cid } => OwnedEvent::RxOverrun { handle, cid },
            Self::L2capChannelUnreliable { handle, cid } => {
                OwnedEvent::L2capChannelUnreliable { handle, cid }
            }
            Self::L2capFlush {
                handle,
                cid,
                first_seq,
                last_seq,
            } => OwnedEvent::L2capFlush {
                handle,
                cid,
                first_seq,
                last_seq,
            },
            Self::LinkKeyRequest {
                addr,
                remote_supports_ssp,
            } => OwnedEvent::LinkKeyRequest {
                addr,
                remote_supports_ssp,
            },
            Self::LinkKeyNotification {
                handle,
                addr,
                key,
                key_type,
                bonded,
                security,
            } => OwnedEvent::LinkKeyNotification {
                handle,
                addr,
                key,
                key_type,
                bonded,
                security,
            },
            Self::LinkKeyRejected {
                handle,
                addr,
                key_type,
            } => OwnedEvent::LinkKeyRejected {
                handle,
                addr,
                key_type,
            },
            Self::PairingRequest { addr } => OwnedEvent::PairingRequest { addr },
            Self::IoCapabilityRequest { addr } => OwnedEvent::IoCapabilityRequest { addr },
            Self::UserConfirmationRequest {
                addr,
                numeric_value,
            } => OwnedEvent::UserConfirmationRequest {
                addr,
                numeric_value,
            },
            Self::UserPasskeyRequest { addr } => OwnedEvent::UserPasskeyRequest { addr },
            Self::UserPasskeyNotification { addr, passkey } => {
                OwnedEvent::UserPasskeyNotification { addr, passkey }
            }
            Self::RemoteOobDataRequest { addr } => OwnedEvent::RemoteOobDataRequest { addr },
            Self::PinCodeRequest { addr } => OwnedEvent::PinCodeRequest { addr },
            Self::SimplePairingComplete {
                handle,
                addr,
                status,
                security,
            } => OwnedEvent::SimplePairingComplete {
                handle,
                addr,
                status,
                security,
            },
            Self::AuthenticationComplete {
                handle,
                addr,
                status,
                security,
            } => OwnedEvent::AuthenticationComplete {
                handle,
                addr,
                status,
                security,
            },
            Self::EncryptionChanged {
                handle,
                status,
                encryption,
                key_size,
                security,
            } => OwnedEvent::EncryptionChanged {
                handle,
                status,
                encryption,
                key_size,
                security,
            },
            Self::SecurityRequired {
                handle,
                addr,
                psm,
                requirements,
            } => OwnedEvent::SecurityRequired {
                handle,
                addr,
                psm,
                requirements,
            },
            Self::SecurityMismatch {
                handle,
                addr,
                expected,
                key_type,
            } => OwnedEvent::SecurityMismatch {
                handle,
                addr,
                expected,
                key_type,
            },
            Self::SecurityReplyFailed {
                addr,
                kind,
                status,
                prompt_available,
            } => OwnedEvent::SecurityReplyFailed {
                addr,
                kind,
                status,
                prompt_available,
            },
            Self::SdpServiceRecord {
                handle,
                record_handle,
                attributes,
            } => OwnedEvent::SdpServiceRecord {
                handle,
                record_handle,
                attributes: attributes.as_bytes().to_vec(),
            },
            Self::SdpComplete {
                handle,
                total_records,
            } => OwnedEvent::SdpComplete {
                handle,
                total_records,
            },
            Self::SdpMore { handle } => OwnedEvent::SdpMore { handle },
            Self::SdpError { handle, error } => OwnedEvent::SdpError { handle, error },
            Self::SdpRawResponse { handle, data } => OwnedEvent::SdpRawResponse {
                handle,
                data: data.to_vec(),
            },
            Self::SdpServerConfigError { error } => OwnedEvent::SdpServerConfigError { error },
        }
    }
}

impl From<DeviceInfo<'_>> for OwnedDeviceInfo {
    fn from(info: DeviceInfo<'_>) -> Self {
        Self {
            addr: info.addr,
            class_of_device: info.class_of_device,
            rssi: info.rssi,
            page_scan_repetition_mode: info.page_scan_repetition_mode,
            clock_offset: info.clock_offset,
            name: info.name.map(String::from),
            name_truncated: info.name_truncated,
            name_is_shortened: info.name_is_shortened,
            eir: info.eir.map(|eir| eir.raw().to_vec()),
            last_seen: info.last_seen,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copies_borrowed_payloads() {
        let event = Event::RemoteName {
            addr: BdAddr::NULL,
            status: Status::SUCCESS,
            name: Some("phone"),
            raw: b"phone",
        };
        assert_eq!(
            event.into_owned(),
            OwnedEvent::RemoteName {
                addr: BdAddr::NULL,
                status: Status::SUCCESS,
                name: Some(String::from("phone")),
                raw: b"phone".to_vec(),
            }
        );
    }
}
