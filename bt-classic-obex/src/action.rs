//! Transport-neutral action surface for OBEX bearer adapters.
//!
//! An L2CAP adapter yields [`ObexAction::L2cap`] values. An RFCOMM adapter
//! yields [`ObexAction::Rfcomm`] lifecycle/data values and also wraps SDP
//! actions discovered through the core SDP client. Applications apply L2CAP
//! actions to a stack and RFCOMM actions to the `RfcommSession` they share with
//! SPP, HFP, and any other RFCOMM profile.
//!
//! RFCOMM `Send` returns [`bt_classic_core::Error::WouldBlock`] when the DLC
//! cannot accept the packet yet. The adapter keeps the packet queued; the
//! application must call its `send_complete` method with the result before
//! polling the adapter again.

use bt_classic_core::{
    ConnHandle, Error as CoreError, HostOps, Instant, L2capAction, OwnerId, PendingActions,
};
use bt_classic_rfcomm::{RfcommSession, ServerChannel};

use crate::error::Error;

/// One RFCOMM operation issued by an OBEX RFCOMM adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RfcommObexAction<'a> {
    /// Register a server channel for inbound DLCs.
    Listen {
        /// ACL connection handle.
        handle: ConnHandle,
        /// RFCOMM server channel.
        server_channel: ServerChannel,
    },
    /// Open an outbound DLC on the peer's server channel.
    Connect {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Peer RFCOMM server channel.
        server_channel: ServerChannel,
    },
    /// Accept an inbound DLC.
    Accept {
        /// Inbound DLCI.
        dlci: u8,
    },
    /// Reject an inbound DLC.
    Reject {
        /// Inbound DLCI.
        dlci: u8,
    },
    /// Send one complete OBEX packet on a DLC.
    Send {
        /// DLCI.
        dlci: u8,
        /// Packet bytes, valid until the next adapter poll.
        data: &'a [u8],
    },
    /// Close the OBEX DLC.
    Disconnect {
        /// DLCI.
        dlci: u8,
    },
}

impl RfcommObexAction<'_> {
    /// Applies this action to a shared RFCOMM session.
    ///
    /// `Send` may return [`bt_classic_rfcomm::Error::WouldBlock`]; the OBEX
    /// RFCOMM adapter retains the packet for a later retry. Accept, reject, and
    /// disconnect treat a DLC that already closed as done.
    pub fn apply<
        const MAX_DLCS: usize,
        const TX_CAPACITY: usize,
        const RX_BACKLOG: usize,
        const MAX_EVENTS: usize,
    >(
        self,
        rfcomm: &mut RfcommSession<MAX_DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>,
        now: Instant,
    ) -> Result<(), bt_classic_rfcomm::Error> {
        match self {
            Self::Listen {
                handle,
                server_channel,
            } => rfcomm.listen(now, handle, server_channel),
            Self::Connect {
                handle,
                server_channel,
            } => rfcomm.connect(now, handle, server_channel),
            Self::Accept { dlci } => match rfcomm.accept(now, dlci) {
                Ok(()) | Err(bt_classic_rfcomm::Error::NotFound) => Ok(()),
                Err(error) => Err(error),
            },
            Self::Reject { dlci } => match rfcomm.reject(now, dlci) {
                Ok(()) | Err(bt_classic_rfcomm::Error::NotFound) => Ok(()),
                Err(error) => Err(error),
            },
            Self::Send { dlci, data } => rfcomm.send(dlci, data),
            Self::Disconnect { dlci } => match rfcomm.close_at(now, dlci) {
                Ok(()) | Err(bt_classic_rfcomm::Error::NotFound) => Ok(()),
                Err(error) => Err(error),
            },
        }
    }
}

/// A facade that emits [`ObexAction`] values.
///
/// Combine it with [`bt_classic_core::Profile`] through [`ObexProfile`] to get
/// the uniform registration, timer, and event-handling surface.
///
/// Composed applications use this trait with [`crate::drive_obex`] (or
/// [`crate::drive_obex_for`]) so SDP/L2CAP operations and RFCOMM lifecycle/data
/// operations share one queue. `bt_classic_embassy::Actions` also delegates its
/// OBEX driver to this helper.
pub trait ObexActionSource {
    /// Returns the next queued action.
    fn poll_obex_action(&mut self) -> Option<ObexAction<'_>>;

    /// Reports the result of the most recent RFCOMM `Send`.
    ///
    /// The default implementation is for facades that never emit RFCOMM sends.
    fn obex_send_complete(&mut self, result: Result<(), bt_classic_rfcomm::Error>) {
        let _ = result;
    }
}

/// An OBEX profile facade with the common core lifecycle.
///
/// This is the OBEX counterpart of [`bt_classic_core::ActionProfile`]: it bundles
/// registration, event handling, timers, and the OBEX action queue so a driver
/// can service OBEX profiles the same way it services core-action profiles.
pub trait ObexProfile: bt_classic_core::Profile + ObexActionSource {}

impl<T: bt_classic_core::Profile + ObexActionSource> ObexProfile for T {}

/// An [`ObexProfile`] that accepts inbound connections.
pub trait ListeningObexProfile: ObexProfile + bt_classic_core::Listening {}

impl<T: ObexProfile + bt_classic_core::Listening> ListeningObexProfile for T {}

/// An action emitted by an OBEX bearer adapter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObexAction<'a> {
    /// SDP or L2CAP operation.
    L2cap(L2capAction<'a>),
    /// RFCOMM lifecycle or data operation.
    Rfcomm(RfcommObexAction<'a>),
}

impl ObexAction<'_> {
    /// Applies an L2CAP-only action to a stack.
    pub fn apply_l2cap<S: HostOps>(
        self,
        stack: &mut S,
        now: Instant,
        pending: &mut PendingActions,
    ) -> Result<(), CoreError> {
        self.apply_l2cap_for(OwnerId::UNOWNED, stack, now, pending)
    }

    /// Applies an L2CAP-only action on behalf of `owner`.
    pub fn apply_l2cap_for<S: HostOps>(
        self,
        owner: OwnerId,
        stack: &mut S,
        now: Instant,
        pending: &mut PendingActions,
    ) -> Result<(), CoreError> {
        match self {
            Self::L2cap(action) => action.apply_for(owner, stack, now, pending),
            Self::Rfcomm(_) => Err(CoreError::InvalidParameter),
        }
    }

    /// Applies the action, using `rfcomm` for the RFCOMM variants.
    ///
    /// A `Send` that returns [`bt_classic_rfcomm::Error::WouldBlock`] leaves the
    /// packet in the adapter. The caller must notify the adapter with its
    /// `send_complete` method and must not poll it for a new action first.
    pub fn apply<
        S: HostOps,
        const MAX_DLCS: usize,
        const TX_CAPACITY: usize,
        const RX_BACKLOG: usize,
        const MAX_EVENTS: usize,
    >(
        self,
        stack: &mut S,
        rfcomm: &mut RfcommSession<MAX_DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>,
        now: Instant,
        pending: &mut PendingActions,
    ) -> Result<(), Error> {
        self.apply_for(OwnerId::UNOWNED, stack, rfcomm, now, pending)
    }

    /// Applies the action on behalf of `owner`, using `rfcomm` for the RFCOMM
    /// variants.
    pub fn apply_for<
        S: HostOps,
        const MAX_DLCS: usize,
        const TX_CAPACITY: usize,
        const RX_BACKLOG: usize,
        const MAX_EVENTS: usize,
    >(
        self,
        owner: OwnerId,
        stack: &mut S,
        rfcomm: &mut RfcommSession<MAX_DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>,
        now: Instant,
        pending: &mut PendingActions,
    ) -> Result<(), Error> {
        match self {
            Self::L2cap(action) => action
                .apply_for(owner, stack, now, pending)
                .map_err(Error::Core),
            Self::Rfcomm(action) => action.apply(rfcomm, now).map_err(Error::Rfcomm),
        }
    }
}
