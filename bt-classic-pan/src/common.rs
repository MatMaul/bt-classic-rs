//! Queue items shared by the PAN facade.

use bt_classic_core::collections::Vec;
use bt_classic_core::{
    ChannelId, ConnHandle, ConnectionResult, L2capChannelParams, SecurityRequirements, Status,
};

use crate::bnep::{FilterResponse, MacAddr, PanRole, SetupResponse};
use crate::error::Error;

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

pub(crate) enum QueuedEvent<const BUFFER: usize> {
    Connected {
        handle: ConnHandle,
        peer_role: PanRole,
    },
    Frame {
        handle: ConnHandle,
        destination: MacAddr,
        source: MacAddr,
        protocol: u16,
        payload: Vec<u8, BUFFER>,
    },
    FilterChanged {
        handle: ConnHandle,
    },
    FilterResponse {
        handle: ConnHandle,
        multicast: bool,
        code: FilterResponse,
    },
    SetupFailed {
        handle: ConnHandle,
        code: SetupResponse,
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
