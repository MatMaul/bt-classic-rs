//! Owned copies of the core events the profile harnesses need to forward.
//!
//! `bt_classic_core::Event` borrows payload data from the stack, so a harness
//! that records events before forwarding them needs an owned form. Both the
//! simulated pair and the live HCI link use this record and the per-profile
//! mapping functions in the sibling modules.

use bt_classic_core::{
    AttributeList, ChannelDirection, ChannelId, DefaultHost, Event as CoreEvent, OwnerId,
    PacketStatusFlag, ScoLinkType, SdpError, SecurityRequirements,
};
use bt_core::{BdAddr, ConnHandle, Role, Status};

/// An owned, transport-independent core event.
#[derive(Clone, Debug)]
pub enum CoreRecord {
    Connected {
        handle: ConnHandle,
        addr: BdAddr,
    },
    Request {
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
    },
    Opened {
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        mtu: u16,
        direction: ChannelDirection,
    },
    Data {
        handle: ConnHandle,
        cid: ChannelId,
        data: Vec<u8>,
    },
    Closed {
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        direction: ChannelDirection,
        reason: Status,
    },
    TxReady {
        cid: ChannelId,
    },
    SecurityRequired {
        handle: ConnHandle,
        requirements: SecurityRequirements,
    },
    Disconnected {
        handle: ConnHandle,
        reason: Status,
    },
    SdpRecord {
        handle: ConnHandle,
        record_handle: u32,
        attributes: Vec<u8>,
    },
    SdpComplete {
        handle: ConnHandle,
        total_records: u16,
    },
    SdpMore {
        handle: ConnHandle,
    },
    SdpError {
        handle: ConnHandle,
        error: SdpError,
    },
    ScoRequest {
        addr: BdAddr,
        link_type: ScoLinkType,
    },
    ScoConnected {
        handle: ConnHandle,
        acl_handle: ConnHandle,
        addr: BdAddr,
        link_type: ScoLinkType,
    },
    ScoFailed {
        addr: BdAddr,
        status: Status,
    },
    ScoDisconnected {
        handle: ConnHandle,
        reason: Status,
    },
    ScoData {
        handle: ConnHandle,
        packet_status: PacketStatusFlag,
        data: Vec<u8>,
    },
    ScoTxReady {
        handle: ConnHandle,
    },
}

impl CoreRecord {
    /// Rebuilds a borrowed core event from the owned record.
    ///
    /// Profiles consume `&Event`, so a harness that recorded an event first
    /// reconstructs one here. Fields the record does not preserve are filled
    /// with neutral values (`Role::Central`, `BdAddr::NULL`, PSM `0`); profile
    /// facades do not consult them.
    pub fn event(&self) -> CoreEvent<'_> {
        match self {
            Self::Connected { handle, addr } => CoreEvent::Connected {
                handle: *handle,
                addr: *addr,
                role: Role::Central,
                encryption: bt_classic_core::EncryptionEnabled::Off,
            },
            Self::Request { handle, cid, psm } => CoreEvent::L2capChannelRequest {
                handle: *handle,
                cid: *cid,
                psm: *psm,
            },
            Self::Opened {
                handle,
                cid,
                psm,
                mtu,
                direction,
            } => CoreEvent::L2capChannelOpened {
                handle: *handle,
                cid: *cid,
                psm: *psm,
                mtu: *mtu,
                direction: *direction,
            },
            Self::Data { handle, cid, data } => CoreEvent::L2capData {
                handle: *handle,
                cid: *cid,
                data: data.as_slice(),
            },
            Self::Closed {
                handle,
                cid,
                psm,
                direction,
                reason,
            } => CoreEvent::L2capChannelClosed {
                handle: *handle,
                cid: *cid,
                psm: *psm,
                direction: *direction,
                reason: *reason,
            },
            Self::TxReady { cid } => CoreEvent::L2capTxReady { cid: *cid },
            Self::SecurityRequired {
                handle,
                requirements,
            } => CoreEvent::SecurityRequired {
                handle: *handle,
                addr: BdAddr::NULL,
                psm: 0,
                requirements: *requirements,
            },
            Self::Disconnected { handle, reason } => CoreEvent::Disconnected {
                handle: *handle,
                addr: BdAddr::NULL,
                reason: *reason,
            },
            Self::SdpRecord {
                handle,
                record_handle,
                attributes,
            } => CoreEvent::SdpServiceRecord {
                handle: *handle,
                record_handle: *record_handle,
                attributes: AttributeList::new(attributes),
            },
            Self::SdpComplete {
                handle,
                total_records,
            } => CoreEvent::SdpComplete {
                handle: *handle,
                total_records: *total_records,
            },
            Self::SdpMore { handle } => CoreEvent::SdpMore { handle: *handle },
            Self::SdpError { handle, error } => CoreEvent::SdpError {
                handle: *handle,
                error: *error,
            },
            Self::ScoRequest { addr, link_type } => CoreEvent::ScoConnectionRequest {
                addr: *addr,
                link_type: *link_type,
            },
            Self::ScoConnected {
                handle,
                acl_handle,
                addr,
                link_type,
            } => CoreEvent::ScoConnected {
                handle: *handle,
                acl_handle: *acl_handle,
                addr: *addr,
                link_type: *link_type,
            },
            Self::ScoFailed { addr, status } => CoreEvent::ScoConnectionFailed {
                addr: *addr,
                status: *status,
            },
            Self::ScoDisconnected { handle, reason } => CoreEvent::ScoDisconnected {
                handle: *handle,
                reason: *reason,
            },
            Self::ScoData {
                handle,
                packet_status,
                data,
            } => CoreEvent::ScoData {
                handle: *handle,
                packet_status: *packet_status,
                data: data.as_slice(),
            },
            Self::ScoTxReady { handle } => CoreEvent::ScoTxReady { handle: *handle },
        }
    }

    /// Copies one core event into an owned record.
    ///
    /// Events that no profile harness forwards (readiness, discovery, security
    /// prompts, and controller diagnostics) return `None`.
    pub fn from_core(event: CoreEvent<'_>) -> Option<Self> {
        Some(match event {
            CoreEvent::Connected { handle, addr, .. } => Self::Connected { handle, addr },
            CoreEvent::L2capChannelRequest { handle, cid, psm } => {
                Self::Request { handle, cid, psm }
            }
            CoreEvent::L2capChannelOpened {
                handle,
                cid,
                psm,
                mtu,
                direction,
            } => Self::Opened {
                handle,
                cid,
                psm,
                mtu,
                direction,
            },
            CoreEvent::L2capData { handle, cid, data } => Self::Data {
                handle,
                cid,
                data: data.to_vec(),
            },
            CoreEvent::L2capChannelClosed {
                handle,
                cid,
                psm,
                direction,
                reason,
            } => Self::Closed {
                handle,
                cid,
                psm,
                direction,
                reason,
            },
            CoreEvent::L2capTxReady { cid } => Self::TxReady { cid },
            CoreEvent::SecurityRequired {
                handle,
                requirements,
                ..
            } => Self::SecurityRequired {
                handle,
                requirements,
            },
            CoreEvent::Disconnected { handle, reason, .. } => Self::Disconnected { handle, reason },
            CoreEvent::SdpServiceRecord {
                handle,
                record_handle,
                attributes,
            } => Self::SdpRecord {
                handle,
                record_handle,
                attributes: attributes.as_bytes().to_vec(),
            },
            CoreEvent::SdpComplete {
                handle,
                total_records,
            } => Self::SdpComplete {
                handle,
                total_records,
            },
            CoreEvent::SdpMore { handle } => Self::SdpMore { handle },
            CoreEvent::SdpError { handle, error } => Self::SdpError { handle, error },
            CoreEvent::ScoConnectionRequest { addr, link_type } => {
                Self::ScoRequest { addr, link_type }
            }
            CoreEvent::ScoConnected {
                handle,
                acl_handle,
                addr,
                link_type,
            } => Self::ScoConnected {
                handle,
                acl_handle,
                addr,
                link_type,
            },
            CoreEvent::ScoConnectionFailed { addr, status } => Self::ScoFailed { addr, status },
            CoreEvent::ScoDisconnected { handle, reason } => {
                Self::ScoDisconnected { handle, reason }
            }
            CoreEvent::ScoData {
                handle,
                packet_status,
                data,
            } => Self::ScoData {
                handle,
                packet_status,
                data: data.to_vec(),
            },
            CoreEvent::ScoTxReady { handle } => Self::ScoTxReady { handle },
            _ => return None,
        })
    }
}

/// A recorded event together with the owner the core assigned to it.
#[derive(Clone, Debug)]
pub struct RoutedCoreRecord {
    /// The facade that owns the event, or `None` for a broadcast event.
    pub owner: Option<OwnerId>,
    /// The owned event.
    pub record: CoreRecord,
}

/// Drains every core event the profile harnesses can forward.
///
/// `poll_event` can return `None` once while discarding a stale payload event
/// whose channel no longer exists, so poll a few extra times before concluding
/// the queue is empty.
pub fn drain_core(stack: &mut DefaultHost) -> Vec<CoreRecord> {
    let mut records = Vec::new();
    let mut idle = 0;
    while idle < 8 {
        let Some(event) = stack.poll_event() else {
            idle += 1;
            continue;
        };
        idle = 0;
        if let Some(record) = CoreRecord::from_core(event) {
            records.push(record);
        }
    }
    records
}

/// Drains every core event together with its routing owner.
///
/// Harnesses that drive several standalone facades on one link use this to
/// route each event only to the facade whose owner matches.
pub fn drain_routed_core(stack: &mut DefaultHost) -> Vec<RoutedCoreRecord> {
    let mut records = Vec::new();
    let mut idle = 0;
    while idle < 8 {
        let Some(routed) = stack.poll_routed_event() else {
            idle += 1;
            continue;
        };
        idle = 0;
        if let Some(record) = CoreRecord::from_core(routed.event) {
            records.push(RoutedCoreRecord {
                owner: routed.owner,
                record,
            });
        }
    }
    records
}
