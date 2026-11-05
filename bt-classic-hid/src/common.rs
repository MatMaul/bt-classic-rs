//! Queue items shared by the host and device facades.

use bt_classic_core::warn;

use bt_classic_core::collections::Vec;

use bt_classic_core::{
    ChannelId, ConnHandle, ConnectionResult, L2capChannelParams, SecurityRequirements, Status,
};

use crate::error::Error;
use crate::hidp::{HandshakeStatus, Protocol, ReportType};
use crate::profile::{HidChannels, HidReportRequest};

pub(crate) enum QueuedAction {
    SdpConnect(ConnHandle),
    SdpSearch(ConnHandle),
    SdpContinue(ConnHandle),
    SdpDisconnect(ConnHandle),
    L2capConnect {
        handle: ConnHandle,
        psm: u16,
        params: L2capChannelParams,
    },
    L2capAccept {
        cid: ChannelId,
        params: L2capChannelParams,
    },
    L2capReject {
        cid: ChannelId,
        result: ConnectionResult,
    },
    L2capDisconnect(ChannelId),
}

pub(crate) struct OutMessage<const N: usize> {
    pub(crate) cid: ChannelId,
    len: u16,
    data: [u8; N],
}

impl<const N: usize> OutMessage<N> {
    pub(crate) fn new(cid: ChannelId, data: &[u8]) -> Result<Self, Error> {
        if data.len() > N || data.len() > u16::MAX as usize {
            warn!(
                "hidp",
                "message dropped",
                text("does not fit the outgoing buffer"),
                dec("len", data.len() as u32)
            );
            return Err(Error::NoResources);
        }
        let mut message = Self {
            cid,
            len: data.len() as u16,
            data: [0; N],
        };
        message.data[..data.len()].copy_from_slice(data);
        Ok(message)
    }

    #[must_use]
    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.data[..usize::from(self.len)]
    }
}

pub(crate) enum QueuedEvent<const REPORT: usize> {
    Connected {
        handle: ConnHandle,
        channels: HidChannels,
    },
    InputReport {
        handle: ConnHandle,
        report_type: ReportType,
        report_id: u8,
        data: Vec<u8, REPORT>,
    },
    OutputReport {
        handle: ConnHandle,
        report_id: u8,
        data: Vec<u8, REPORT>,
    },
    FeatureReport {
        handle: ConnHandle,
        report_id: u8,
        data: Vec<u8, REPORT>,
    },
    ReportRequest {
        handle: ConnHandle,
        request: HidReportRequest,
    },
    Handshake {
        handle: ConnHandle,
        status: HandshakeStatus,
    },
    ProtocolChanged {
        handle: ConnHandle,
        protocol: Protocol,
    },
    IdleChanged {
        handle: ConnHandle,
        idle: u8,
    },
    VirtualCableUnplug {
        handle: ConnHandle,
    },
    Disconnected {
        handle: ConnHandle,
        reason: Status,
    },
    SecurityRequired {
        handle: ConnHandle,
        requirements: SecurityRequirements,
    },
    Error(Error),
}
