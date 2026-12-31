//! Queue items and link bookkeeping shared by the host and device facades.

use bt_core::warn;

use bt_core::collections::Vec;

use bt_classic_core::{
    ChannelId, ConnectionResult, L2capChannelParams, SecurityRequirements, SecurityState,
};
use bt_core::{ConnHandle, Status};

use crate::error::Error;
use crate::hidp::{HandshakeStatus, Protocol, ReportType};
use crate::profile::{HidChannels, HidReportRequest};

/// The security state of the ACL links a facade does not use yet.
///
/// A facade sees the events of every link but starts to use one only when the
/// application or the peer opens HID on it, which can be after the link was
/// secured. The state is not reported again, so it is kept until then.
pub(crate) struct UntrackedSecurity<const LINKS: usize> {
    links: Vec<(ConnHandle, SecurityState), LINKS>,
}

impl<const LINKS: usize> UntrackedSecurity<LINKS> {
    pub(crate) const fn new() -> Self {
        Self { links: Vec::new() }
    }

    /// Starts to follow a link that came up.
    pub(crate) fn link_up(&mut self, handle: ConnHandle) {
        self.remove(handle);
        if self.links.push((handle, SecurityState::NONE)).is_err() {
            warn!(
                "hidp",
                "link security not recorded",
                text("too many links without HID")
            );
        }
    }

    /// Records the latest state of `handle`. The core can report the end of an
    /// authentication after the link went down, so only a known link counts.
    pub(crate) fn set(&mut self, handle: ConnHandle, state: SecurityState) {
        if let Some((_, known)) = self.links.iter_mut().find(|(link, _)| *link == handle) {
            *known = state;
        }
    }

    /// Hands over the state of a link the facade starts to use.
    pub(crate) fn take(&mut self, handle: ConnHandle) -> SecurityState {
        self.links
            .iter()
            .position(|(known, _)| *known == handle)
            .map_or(SecurityState::NONE, |index| self.links.swap_remove(index).1)
    }

    /// Forgets a link that went down. Its handle may name another link next.
    pub(crate) fn remove(&mut self, handle: ConnHandle) {
        self.links.retain(|(known, _)| *known != handle);
    }
}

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
