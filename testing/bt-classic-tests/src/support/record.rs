//! Owned copies of the core events the profile harnesses need to forward.
//!
//! `bt_classic_core::Event` borrows payload data from the stack, so a harness
//! that records events before forwarding them needs an owned form. Both the
//! simulated pair and the live HCI link use this record and the per-profile
//! mapping functions in the sibling modules.

use bt_classic_core::{
    BdAddr, ChannelDirection, ChannelId, ConnHandle, DefaultStack, Event as CoreEvent, ScoLinkType,
    SdpError, SecurityRequirements, Status,
};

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
        packet_status: u8,
        data: Vec<u8>,
    },
    ScoTxReady {
        handle: ConnHandle,
    },
}

impl CoreRecord {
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
                reason,
            } => Self::Closed {
                handle,
                cid,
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

/// Drains every core event the profile harnesses can forward.
///
/// `poll_event` can return `None` once while discarding a stale payload event
/// whose channel no longer exists, so poll a few extra times before concluding
/// the queue is empty.
pub fn drain_core(stack: &mut DefaultStack) -> Vec<CoreRecord> {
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
