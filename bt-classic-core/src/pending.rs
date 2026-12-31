//! Bounded retry queues for applications that apply profile actions.
//!
//! Profile facades emit one action at a time and rely on the caller to retry an
//! operation that returned [`Error::WouldBlock`].
//! These queues keep the operations that could not be submitted, so an
//! application can drain them on the next service pass. Every queue has a
//! fixed capacity; a full queue reports [`Error::NoResources`].
//!
//! [`PendingActions`] bundles the three queues that profile actions use.
//! The SCO queue holds both control operations (setup, accept, reject,
//! disconnect) and audio packets, so a transient `WouldBlock` never aborts the
//! generic action loop. The queues are convenience wrappers for
//! [`crate::DefaultHost`] and the reachable profile action payload sizes.
//! Applications with a custom stack configuration can apply the same retry
//! policy directly.

use bt_core::collections::{Deque, Vec};

use crate::ops::authorize_l2cap;
use crate::{
    AttributeRange, ChannelId, HostOps, L2capChannelParams, OwnerId, ScoParams,
    sdp::MAX_SERVICE_UUIDS,
};
use bt_core::{ConnHandle, Error, HostRejectReason, Instant, Uuid};

const MAX_PENDING_CONNECTS: usize = 4;
const MAX_PENDING_DISCONNECTS: usize = 4;
// Deferred L2CAP sends. The bounded build matches the stack's ACL TX queue
// depth, so the queue never holds more SDUs than the controller can drain. The
// heap-backed build pays nothing for the extra slots statically, so it keeps
// the larger bound for multi-connection hosts.
#[cfg(not(feature = "alloc"))]
const MAX_PENDING_SENDS: usize = 2;
#[cfg(feature = "alloc")]
const MAX_PENDING_SENDS: usize = 4;
const MAX_PENDING_SDU: usize = 672;
const MAX_PENDING_SCO_CONTROL: usize = 4;
const MAX_PENDING_SCO_SENDS: usize = 8;
const MAX_PENDING_SCO_PACKET: usize = 64;
const MAX_PENDING_SDP: usize = 8;
/// Maximum number of attribute ranges retained for a deferred SDP search.
const MAX_PENDING_SDP_ATTRIBUTES: usize = 64;

/// Moves the operations left in a drained queue back into `queue`.
///
/// A retry pass drains a queue into a local deque and returns on the first
/// error that is neither `WouldBlock` nor `NotFound`. The operations behind the
/// failing one have not been attempted yet, so they are put back for the next
/// pass. `queue` and `drained` never hold more than `N` items in total, because
/// `drained` was taken from `queue` and items only move between the two, so the
/// pushes cannot overflow.
fn requeue<T, const N: usize>(queue: &mut Deque<T, N>, drained: &mut Deque<T, N>) {
    while let Some(item) = drained.pop_front() {
        let _ = queue.push_back(item);
    }
}

/// Deferred L2CAP connections, sends, and disconnects.
///
/// The SDU capacity matches [`crate::DefaultHost`]'s `L2CAP_MTU`. A larger SDU for a
/// custom stack configuration is reported as `NoResources`.
#[derive(Debug, Default)]
pub struct PendingL2cap {
    connects: Deque<(ConnHandle, u16, L2capChannelParams, OwnerId), MAX_PENDING_CONNECTS>,
    sends: Deque<
        (
            ChannelId,
            OwnerId,
            bt_core::collections::Vec<u8, MAX_PENDING_SDU>,
        ),
        MAX_PENDING_SENDS,
    >,
    disconnects: Deque<(ChannelId, OwnerId), MAX_PENDING_DISCONNECTS>,
}

impl PendingL2cap {
    /// Creates an empty queue.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            connects: Deque::new(),
            sends: Deque::new(),
            disconnects: Deque::new(),
        }
    }

    /// Returns whether any operation is still deferred.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.connects.is_empty() && self.sends.is_empty() && self.disconnects.is_empty()
    }

    /// Returns whether one more SDU from `owner` can be deferred.
    ///
    /// An owner keeps at most one deferred SDU, so one congested channel
    /// cannot use up the queue that every facade shares.
    #[must_use]
    pub fn can_defer_send(&self, owner: OwnerId) -> bool {
        !self.sends.is_full() && self.sends.iter().all(|(_, queued, _)| *queued != owner)
    }

    fn send_is_deferred(&self, cid: ChannelId) -> bool {
        self.sends.iter().any(|(queued, _, _)| *queued == cid)
    }

    /// Opens a channel or queues the request for a later retry.
    pub fn connect(
        &mut self,
        stack: &mut impl HostOps,
        now: Instant,
        handle: ConnHandle,
        psm: u16,
        params: L2capChannelParams,
    ) -> Result<(), Error> {
        self.connect_for(stack, now, handle, psm, params, OwnerId::UNOWNED)
    }

    /// Opens a channel on behalf of `owner`, or queues the request for a later
    /// retry.
    pub fn connect_for(
        &mut self,
        stack: &mut impl HostOps,
        now: Instant,
        handle: ConnHandle,
        psm: u16,
        params: L2capChannelParams,
        owner: OwnerId,
    ) -> Result<(), Error> {
        let psm = crate::Psm::new(psm).ok_or(Error::InvalidParameter)?;
        match stack.l2cap_connect_with_params(now, handle, psm, params) {
            Ok(cid) => {
                if owner != OwnerId::UNOWNED {
                    let _ = stack.l2cap_set_owner(cid, owner);
                }
                Ok(())
            }
            Err(Error::NotFound) => Ok(()),
            Err(Error::WouldBlock) => self
                .connects
                .push_back((handle, psm.get(), params, owner))
                .map_err(|_| Error::NoResources),
            Err(error) => Err(error),
        }
    }

    /// Sends one SDU or queues it for a later retry.
    pub fn send(
        &mut self,
        stack: &mut impl HostOps,
        cid: ChannelId,
        data: &[u8],
    ) -> Result<(), Error> {
        self.send_for(stack, cid, data, OwnerId::UNOWNED)
    }

    /// Sends one SDU on behalf of `owner`, or queues it for a later retry.
    pub fn send_for(
        &mut self,
        stack: &mut impl HostOps,
        cid: ChannelId,
        data: &[u8],
        owner: OwnerId,
    ) -> Result<(), Error> {
        match authorize_l2cap(stack, cid, owner, false) {
            Ok(_) => {}
            Err(Error::NotFound) => return Ok(()),
            Err(error) => return Err(error),
        }
        // An SDU already deferred for this channel has to go out first.
        let result = if self.send_is_deferred(cid) {
            Err(Error::WouldBlock)
        } else {
            stack.l2cap_send(cid, data)
        };
        match result {
            Ok(()) | Err(Error::NotFound) => Ok(()),
            Err(Error::WouldBlock) => {
                let mut copy = bt_core::collections::Vec::new();
                copy.extend_from_slice(data)
                    .map_err(|_| Error::NoResources)?;
                self.sends
                    .push_back((cid, owner, copy))
                    .map_err(|_| Error::NoResources)
            }
            Err(Error::UnexpectedEvent) => {
                // The peer closed the channel while a frame was queued. That
                // is teardown, not a protocol failure.
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    /// Disconnects a channel or queues the request for a later retry.
    pub fn disconnect(&mut self, stack: &mut impl HostOps, cid: ChannelId) -> Result<(), Error> {
        self.disconnect_for(stack, cid, OwnerId::UNOWNED)
    }

    /// Disconnects a channel on behalf of `owner`, or queues the request for a
    /// later retry.
    pub fn disconnect_for(
        &mut self,
        stack: &mut impl HostOps,
        cid: ChannelId,
        owner: OwnerId,
    ) -> Result<(), Error> {
        match authorize_l2cap(stack, cid, owner, false) {
            Ok(_) => {}
            Err(Error::NotFound) => return Ok(()),
            Err(error) => return Err(error),
        }
        match stack.l2cap_disconnect(cid) {
            Ok(()) | Err(Error::NotFound) => Ok(()),
            Err(Error::WouldBlock) => self
                .disconnects
                .push_back((cid, owner))
                .map_err(|_| Error::NoResources),
            Err(error) => Err(error),
        }
    }

    /// Retries every deferred operation that can make progress.
    ///
    /// A non-retryable error is reported for the operation that produced it and
    /// the operations queued behind it stay deferred for the next pass.
    pub fn retry(&mut self, stack: &mut impl HostOps, now: Instant) -> Result<(), Error> {
        let mut connects = core::mem::take(&mut self.connects);
        while let Some((handle, psm, params, owner)) = connects.pop_front() {
            let psm = match crate::Psm::new(psm) {
                Some(psm) => psm,
                None => {
                    requeue(&mut self.connects, &mut connects);
                    return Err(Error::InvalidParameter);
                }
            };
            match stack.l2cap_connect_with_params(now, handle, psm, params) {
                Ok(cid) => {
                    if owner != OwnerId::UNOWNED {
                        let _ = stack.l2cap_set_owner(cid, owner);
                    }
                }
                Err(Error::NotFound) => {}
                Err(Error::WouldBlock) => self
                    .connects
                    .push_back((handle, psm.get(), params, owner))
                    .map_err(|_| Error::NoResources)?,
                Err(error) => {
                    requeue(&mut self.connects, &mut connects);
                    return Err(error);
                }
            }
        }

        let mut disconnects = core::mem::take(&mut self.disconnects);
        while let Some((cid, owner)) = disconnects.pop_front() {
            match authorize_l2cap(stack, cid, owner, false) {
                Ok(_) => {}
                Err(Error::NotFound | Error::NotOwner) => continue,
                Err(error) => {
                    requeue(&mut self.disconnects, &mut disconnects);
                    return Err(error);
                }
            }
            match stack.l2cap_disconnect(cid) {
                Ok(()) | Err(Error::NotFound) => {}
                Err(Error::WouldBlock) => self
                    .disconnects
                    .push_back((cid, owner))
                    .map_err(|_| Error::NoResources)?,
                Err(error) => {
                    requeue(&mut self.disconnects, &mut disconnects);
                    return Err(error);
                }
            }
        }

        // A busy channel holds back its own SDUs only, so every channel keeps
        // its submission order without waiting for the others.
        let mut sends = core::mem::take(&mut self.sends);
        while let Some((cid, owner, data)) = sends.pop_front() {
            if self.send_is_deferred(cid) {
                self.sends
                    .push_back((cid, owner, data))
                    .map_err(|_| Error::NoResources)?;
                continue;
            }
            match authorize_l2cap(stack, cid, owner, false) {
                Ok(_) => {}
                Err(Error::NotFound | Error::NotOwner) => continue,
                Err(error) => {
                    requeue(&mut self.sends, &mut sends);
                    return Err(error);
                }
            }
            match stack.l2cap_send(cid, &data) {
                Ok(()) | Err(Error::NotFound) => {}
                Err(Error::WouldBlock) => self
                    .sends
                    .push_back((cid, owner, data))
                    .map_err(|_| Error::NoResources)?,
                Err(Error::UnexpectedEvent) => {}
                Err(error) => {
                    requeue(&mut self.sends, &mut sends);
                    return Err(error);
                }
            }
        }

        Ok(())
    }
}

/// Deferred SCO control operations and sends.
///
/// Control operations keep their submission order. A transient `WouldBlock`
/// (for example, a setup that races an existing link) is retried on the next
/// service pass instead of aborting the caller's action loop. The packet
/// capacity is the largest HCI SCO payload accepted by [`crate::DefaultHost`].
#[derive(Debug, Default)]
pub struct PendingSco {
    control: Deque<PendingScoControl, MAX_PENDING_SCO_CONTROL>,
    sends: Deque<
        (
            ConnHandle,
            bt_core::collections::Vec<u8, MAX_PENDING_SCO_PACKET>,
        ),
        MAX_PENDING_SCO_SENDS,
    >,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PendingScoControl {
    Setup {
        handle: ConnHandle,
        params: ScoParams,
    },
    Accept {
        handle: ConnHandle,
        params: ScoParams,
    },
    Reject {
        handle: ConnHandle,
        reason: HostRejectReason,
    },
    Disconnect {
        handle: ConnHandle,
    },
}

impl PendingSco {
    /// Creates an empty queue.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            control: Deque::new(),
            sends: Deque::new(),
        }
    }

    /// Returns whether any operation is deferred.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.control.is_empty() && self.sends.is_empty()
    }

    /// Sets up a synchronous link or queues the request for a later retry.
    pub fn setup(
        &mut self,
        stack: &mut impl HostOps,
        now: Instant,
        handle: ConnHandle,
        params: ScoParams,
    ) -> Result<(), Error> {
        // Once one control operation is deferred, queue every later one so the
        // submission order is preserved.
        if !self.control.is_empty() {
            return self.push_control(PendingScoControl::Setup { handle, params });
        }
        match stack.setup_sco(now, handle, params) {
            Ok(()) | Err(Error::NotFound) => Ok(()),
            Err(Error::WouldBlock) => {
                self.push_control(PendingScoControl::Setup { handle, params })
            }
            Err(error) => Err(error),
        }
    }

    /// Accepts an inbound synchronous request or queues it for a later retry.
    pub fn accept(
        &mut self,
        stack: &mut impl HostOps,
        now: Instant,
        handle: ConnHandle,
        params: ScoParams,
    ) -> Result<(), Error> {
        if !self.control.is_empty() {
            return self.push_control(PendingScoControl::Accept { handle, params });
        }
        match stack.accept_sco(now, handle, params) {
            Ok(()) | Err(Error::NotFound) => Ok(()),
            Err(Error::WouldBlock) => {
                self.push_control(PendingScoControl::Accept { handle, params })
            }
            Err(error) => Err(error),
        }
    }

    /// Rejects an inbound synchronous request or queues the rejection.
    pub fn reject(
        &mut self,
        stack: &mut impl HostOps,
        handle: ConnHandle,
        reason: HostRejectReason,
    ) -> Result<(), Error> {
        if !self.control.is_empty() {
            return self.push_control(PendingScoControl::Reject { handle, reason });
        }
        match stack.reject_sco(handle, reason) {
            Ok(()) | Err(Error::NotFound) => Ok(()),
            Err(Error::WouldBlock) => {
                self.push_control(PendingScoControl::Reject { handle, reason })
            }
            Err(error) => Err(error),
        }
    }

    /// Disconnects the synchronous link or queues the request for a later retry.
    pub fn disconnect(
        &mut self,
        stack: &mut impl HostOps,
        handle: ConnHandle,
    ) -> Result<(), Error> {
        if !self.control.is_empty() {
            return self.push_control(PendingScoControl::Disconnect { handle });
        }
        match stack.disconnect_sco(handle) {
            Ok(()) | Err(Error::NotFound) => Ok(()),
            Err(Error::WouldBlock) => self.push_control(PendingScoControl::Disconnect { handle }),
            Err(error) => Err(error),
        }
    }

    fn push_control(&mut self, action: PendingScoControl) -> Result<(), Error> {
        self.control
            .push_back(action)
            .map_err(|_| Error::NoResources)
    }

    /// Sends one SCO packet or queues it for a later retry.
    pub fn send(
        &mut self,
        stack: &mut impl HostOps,
        handle: ConnHandle,
        data: &[u8],
    ) -> Result<(), Error> {
        // A packet already deferred for this link has to go out first.
        let result = if self.sends.iter().any(|(queued, _)| *queued == handle) {
            Err(Error::WouldBlock)
        } else {
            stack.sco_send(handle, data)
        };
        match result {
            Ok(()) | Err(Error::NotFound) => Ok(()),
            Err(Error::WouldBlock) => {
                let mut copy = bt_core::collections::Vec::new();
                copy.extend_from_slice(data)
                    .map_err(|_| Error::NoResources)?;
                self.sends
                    .push_back((handle, copy))
                    .map_err(|_| Error::NoResources)
            }
            Err(error) => Err(error),
        }
    }

    /// Retries deferred SCO control operations and packets.
    ///
    /// A non-retryable error is reported for the operation that produced it and
    /// the operations queued behind it stay deferred for the next pass.
    pub fn retry(&mut self, stack: &mut impl HostOps, now: Instant) -> Result<(), Error> {
        let mut control = core::mem::take(&mut self.control);
        let mut blocked = false;
        while let Some(action) = control.pop_front() {
            let result = match action {
                PendingScoControl::Setup { handle, params } => stack.setup_sco(now, handle, params),
                PendingScoControl::Accept { handle, params } => {
                    stack.accept_sco(now, handle, params)
                }
                PendingScoControl::Reject { handle, reason } => stack.reject_sco(handle, reason),
                PendingScoControl::Disconnect { handle } => stack.disconnect_sco(handle),
            };
            match result {
                Ok(()) | Err(Error::NotFound) => {}
                Err(Error::WouldBlock) => {
                    self.control
                        .push_back(action)
                        .map_err(|_| Error::NoResources)?;
                    blocked = true;
                    break;
                }
                Err(error) => {
                    requeue(&mut self.control, &mut control);
                    return Err(error);
                }
            }
        }
        if blocked {
            while let Some(item) = control.pop_front() {
                self.control
                    .push_back(item)
                    .map_err(|_| Error::NoResources)?;
            }
        }

        let mut sends = core::mem::take(&mut self.sends);
        let mut blocked = false;
        while let Some((handle, data)) = sends.pop_front() {
            match stack.sco_send(handle, &data) {
                Ok(()) | Err(Error::NotFound) => {}
                Err(Error::WouldBlock) => {
                    self.sends
                        .push_back((handle, data))
                        .map_err(|_| Error::NoResources)?;
                    blocked = true;
                    break;
                }
                Err(error) => {
                    requeue(&mut self.sends, &mut sends);
                    return Err(error);
                }
            }
        }
        if blocked {
            while let Some(item) = sends.pop_front() {
                self.sends.push_back(item).map_err(|_| Error::NoResources)?;
            }
        }
        Ok(())
    }
}

/// A deferred combined service search and attribute request.
#[derive(Debug)]
struct PendingSdpSearch {
    handle: ConnHandle,
    owner: OwnerId,
    pattern: Vec<Uuid, MAX_SERVICE_UUIDS>,
    attributes: Vec<AttributeRange, MAX_PENDING_SDP_ATTRIBUTES>,
    max_bytes: u16,
}

/// Deferred SDP channel connects, search/continue requests, and disconnects.
///
/// The core allows one SDP client per link, so an SDP connect that races
/// another profile is queued here instead of being retried by the application.
/// Search and continuation requests that return `WouldBlock` while the
/// previous response is still being delivered are queued the same way. Each
/// deferred operation retains its [`OwnerId`], so a queued connect from one
/// profile stays distinct from another profile waiting on the same link.
/// Handles are deduplicated per owner for connects, disconnects, and
/// continuations.
#[derive(Debug, Default)]
pub struct PendingSdp {
    connects: Deque<(ConnHandle, OwnerId), MAX_PENDING_SDP>,
    disconnects: Deque<(ConnHandle, OwnerId), MAX_PENDING_SDP>,
    searches: Deque<PendingSdpSearch, MAX_PENDING_SDP>,
    continues: Deque<(ConnHandle, OwnerId), MAX_PENDING_SDP>,
}

impl PendingSdp {
    /// Creates an empty queue.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            connects: Deque::new(),
            disconnects: Deque::new(),
            searches: Deque::new(),
            continues: Deque::new(),
        }
    }

    /// Returns whether any operation is deferred.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.connects.is_empty()
            && self.disconnects.is_empty()
            && self.searches.is_empty()
            && self.continues.is_empty()
    }

    /// Opens an SDP channel or queues the request for a later retry.
    pub fn connect(
        &mut self,
        stack: &mut impl HostOps,
        now: Instant,
        handle: ConnHandle,
    ) -> Result<(), Error> {
        self.connect_for(stack, now, handle, OwnerId::UNOWNED)
    }

    /// Opens an SDP channel on behalf of `owner`, or queues the request for a
    /// later retry.
    pub fn connect_for(
        &mut self,
        stack: &mut impl HostOps,
        now: Instant,
        handle: ConnHandle,
        owner: OwnerId,
    ) -> Result<(), Error> {
        match stack.sdp_connect_for(now, handle, owner) {
            Ok(()) | Err(Error::NotFound) => Ok(()),
            Err(Error::WouldBlock) => {
                if !self.connects.iter().any(|(queued_handle, queued_owner)| {
                    *queued_handle == handle && *queued_owner == owner
                }) {
                    self.connects
                        .push_back((handle, owner))
                        .map_err(|_| Error::NoResources)?;
                }
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    /// Closes an SDP channel or queues the request for a later retry.
    pub fn disconnect(
        &mut self,
        stack: &mut impl HostOps,
        handle: ConnHandle,
    ) -> Result<(), Error> {
        self.disconnect_for(stack, handle, OwnerId::UNOWNED)
    }

    /// Closes an SDP channel on behalf of `owner`, or queues the request for a
    /// later retry.
    pub fn disconnect_for(
        &mut self,
        stack: &mut impl HostOps,
        handle: ConnHandle,
        owner: OwnerId,
    ) -> Result<(), Error> {
        match stack.sdp_disconnect_for(handle, owner) {
            Ok(()) | Err(Error::NotFound) => Ok(()),
            Err(Error::WouldBlock) => {
                if !self
                    .disconnects
                    .iter()
                    .any(|(queued_handle, queued_owner)| {
                        *queued_handle == handle && *queued_owner == owner
                    })
                {
                    self.disconnects
                        .push_back((handle, owner))
                        .map_err(|_| Error::NoResources)?;
                }
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    /// Issues an SDP combined search/attribute request, or queues it for a
    /// later retry when the client reports `WouldBlock`.
    pub fn search_attributes(
        &mut self,
        stack: &mut impl HostOps,
        now: Instant,
        handle: ConnHandle,
        pattern: &[Uuid],
        attributes: &[AttributeRange],
        max_bytes: u16,
    ) -> Result<(), Error> {
        self.search_attributes_for(
            stack,
            now,
            handle,
            pattern,
            attributes,
            max_bytes,
            OwnerId::UNOWNED,
        )
    }

    /// Issues an SDP combined search/attribute request on behalf of `owner`,
    /// or queues it for a later retry when the client reports `WouldBlock`.
    #[allow(clippy::too_many_arguments)]
    pub fn search_attributes_for(
        &mut self,
        stack: &mut impl HostOps,
        now: Instant,
        handle: ConnHandle,
        pattern: &[Uuid],
        attributes: &[AttributeRange],
        max_bytes: u16,
        owner: OwnerId,
    ) -> Result<(), Error> {
        let _ = now;
        match stack.sdp_search_attributes_for(handle, pattern, attributes, max_bytes, owner) {
            Ok(()) => Ok(()),
            Err(Error::WouldBlock) => {
                let mut pattern_vec = Vec::new();
                pattern_vec
                    .extend_from_slice(pattern)
                    .map_err(|_| Error::NoResources)?;
                let mut attribute_vec = Vec::new();
                attribute_vec
                    .extend_from_slice(attributes)
                    .map_err(|_| Error::NoResources)?;
                self.searches
                    .push_back(PendingSdpSearch {
                        handle,
                        owner,
                        pattern: pattern_vec,
                        attributes: attribute_vec,
                        max_bytes,
                    })
                    .map_err(|_| Error::NoResources)
            }
            Err(error) => Err(error),
        }
    }

    /// Continues an SDP transaction, or queues the continuation for a later
    /// retry when the client reports `WouldBlock`.
    pub fn continue_transaction(
        &mut self,
        stack: &mut impl HostOps,
        now: Instant,
        handle: ConnHandle,
    ) -> Result<(), Error> {
        self.continue_transaction_for(stack, now, handle, OwnerId::UNOWNED)
    }

    /// Continues an SDP transaction on behalf of `owner`, or queues the
    /// continuation for a later retry when the client reports `WouldBlock`.
    pub fn continue_transaction_for(
        &mut self,
        stack: &mut impl HostOps,
        now: Instant,
        handle: ConnHandle,
        owner: OwnerId,
    ) -> Result<(), Error> {
        let _ = now;
        match stack.sdp_continue_for(handle, owner) {
            Ok(()) => Ok(()),
            Err(Error::WouldBlock) => {
                if !self.continues.iter().any(|(queued_handle, queued_owner)| {
                    *queued_handle == handle && *queued_owner == owner
                }) {
                    self.continues
                        .push_back((handle, owner))
                        .map_err(|_| Error::NoResources)?;
                }
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    /// Retries deferred SDP operations.
    ///
    /// Disconnects run first so a channel released by another profile can be
    /// reused by a queued connect on the same service pass. Search and
    /// continuation requests then run in submission order.
    ///
    /// A non-retryable error is reported for the operation that produced it and
    /// the operations queued behind it stay deferred for the next pass.
    pub fn retry(&mut self, stack: &mut impl HostOps, now: Instant) -> Result<(), Error> {
        let mut disconnects = core::mem::take(&mut self.disconnects);
        while let Some((handle, owner)) = disconnects.pop_front() {
            match stack.sdp_disconnect_for(handle, owner) {
                Ok(()) | Err(Error::NotFound | Error::NotOwner) => {}
                Err(Error::WouldBlock) => self
                    .disconnects
                    .push_back((handle, owner))
                    .map_err(|_| Error::NoResources)?,
                Err(error) => {
                    requeue(&mut self.disconnects, &mut disconnects);
                    return Err(error);
                }
            }
        }

        let mut connects = core::mem::take(&mut self.connects);
        while let Some((handle, owner)) = connects.pop_front() {
            match stack.sdp_connect_for(now, handle, owner) {
                Ok(()) | Err(Error::NotFound | Error::NotOwner) => {}
                Err(Error::WouldBlock) => self
                    .connects
                    .push_back((handle, owner))
                    .map_err(|_| Error::NoResources)?,
                Err(error) => {
                    requeue(&mut self.connects, &mut connects);
                    return Err(error);
                }
            }
        }

        let mut searches = core::mem::take(&mut self.searches);
        while let Some(request) = searches.pop_front() {
            match stack.sdp_search_attributes_for(
                request.handle,
                request.pattern.as_slice(),
                request.attributes.as_slice(),
                request.max_bytes,
                request.owner,
            ) {
                Ok(()) | Err(Error::NotFound | Error::NotOwner) => {}
                Err(Error::WouldBlock) => {
                    self.searches
                        .push_back(request)
                        .map_err(|_| Error::NoResources)?;
                    requeue(&mut self.searches, &mut searches);
                    break;
                }
                Err(error) => {
                    requeue(&mut self.searches, &mut searches);
                    return Err(error);
                }
            }
        }

        let mut continues = core::mem::take(&mut self.continues);
        while let Some((handle, owner)) = continues.pop_front() {
            match stack.sdp_continue_for(handle, owner) {
                Ok(()) | Err(Error::NotFound | Error::NotOwner) => {}
                Err(Error::WouldBlock) => {
                    self.continues
                        .push_back((handle, owner))
                        .map_err(|_| Error::NoResources)?;
                    requeue(&mut self.continues, &mut continues);
                    break;
                }
                Err(error) => {
                    requeue(&mut self.continues, &mut continues);
                    return Err(error);
                }
            }
        }
        Ok(())
    }
}

/// The retry queues used when applying profile actions.
#[derive(Debug, Default)]
pub struct PendingActions {
    /// Deferred L2CAP operations.
    pub l2cap: PendingL2cap,
    /// Deferred SCO control operations and sends.
    pub sco: PendingSco,
    /// Deferred SDP operations.
    pub sdp: PendingSdp,
}

impl PendingActions {
    /// Creates empty queues.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            l2cap: PendingL2cap::new(),
            sco: PendingSco::new(),
            sdp: PendingSdp::new(),
        }
    }

    /// Returns whether any operation is deferred.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.l2cap.is_empty() && self.sco.is_empty() && self.sdp.is_empty()
    }

    /// Returns whether an action that `owner`'s facade queued can be deferred.
    ///
    /// `poll_action` hands the action over for good, so an apply loop checks
    /// this before every poll. What it leaves in the facade is still there for
    /// the next service pass, and the facade sees the back-pressure.
    ///
    /// An owner keeps at most one deferred SDU. Until that one has left, no
    /// action of the owner can be deferred, whatever channel it is for.
    ///
    /// Waiting audio packets do not count. A controller that takes none would
    /// otherwise hold back the commands that end the call.
    #[must_use]
    pub fn can_defer(&self, owner: OwnerId) -> bool {
        self.l2cap.can_defer_send(owner)
    }

    /// Retries every deferred operation that can make progress.
    pub fn retry(&mut self, stack: &mut impl HostOps, now: Instant) -> Result<(), Error> {
        self.sdp.retry(stack, now)?;
        self.l2cap.retry(stack, now)?;
        self.sco.retry(stack, now)
    }
}

#[cfg(test)]
mod tests {
    use super::{PendingActions, PendingL2cap, PendingSco, PendingSdp};
    use crate::{
        ActionSource, AttributeRange, ChannelId, ConnectionResult, HostOps, L2capAction,
        L2capChannelParams, OwnerId, PsmPolicy, ScoParams, drive,
    };
    use bt_core::{ConnHandle, Error, HostRejectReason, Instant, Uuid};
    use std::cell::{Cell, RefCell};

    /// L2CAP behaviour scripted by the retry regression tests.
    #[derive(Clone, Copy, Default, PartialEq, Eq)]
    enum L2capMode {
        /// Every L2CAP operation returns `WouldBlock`, so it is queued.
        #[default]
        Defer,
        /// Operations succeed unless they target the failing raw identifier.
        Serve,
    }

    #[derive(Default)]
    struct Fake {
        calls: RefCell<std::vec::Vec<&'static str>>,
        busy_setup: Cell<bool>,
        missing: Cell<bool>,
        l2cap_mode: Cell<L2capMode>,
        l2cap_failing: Cell<Option<u16>>,
        l2cap_busy: Cell<Option<u16>>,
        l2cap_attempts: RefCell<std::vec::Vec<u16>>,
        sco_defer: Cell<bool>,
        sco_fail: Cell<Option<&'static str>>,
        sdp_defer: Cell<bool>,
        sdp_fail: Cell<Option<&'static str>>,
        sdp_owners: RefCell<std::vec::Vec<OwnerId>>,
    }

    impl Fake {
        fn record(&self, call: &'static str) {
            self.calls.borrow_mut().push(call);
        }

        fn l2cap_result(&self, raw: u16) -> Result<(), Error> {
            self.l2cap_attempts.borrow_mut().push(raw);
            match self.l2cap_mode.get() {
                L2capMode::Defer => Err(Error::WouldBlock),
                L2capMode::Serve if self.l2cap_busy.get() == Some(raw) => Err(Error::WouldBlock),
                L2capMode::Serve if self.l2cap_failing.get() == Some(raw) => {
                    Err(Error::Unsupported)
                }
                L2capMode::Serve => Ok(()),
            }
        }

        fn sco_result(&self, call: &'static str) -> Result<(), Error> {
            if self.sco_defer.get() {
                return Err(Error::WouldBlock);
            }
            if self.sco_fail.get() == Some(call) {
                return Err(Error::Unsupported);
            }
            Ok(())
        }

        fn sdp_result(&self, call: &'static str) -> Result<(), Error> {
            self.record(call);
            if self.sdp_defer.get() {
                return Err(Error::WouldBlock);
            }
            if self.sdp_fail.get() == Some(call) {
                return Err(Error::Unsupported);
            }
            Ok(())
        }
    }

    impl HostOps for Fake {
        fn register_psm(&mut self, _psm: crate::Psm, _policy: PsmPolicy) -> Result<(), Error> {
            unreachable!()
        }

        fn register_psm_for(
            &mut self,
            _psm: crate::Psm,
            _owner: crate::OwnerId,
            _policy: PsmPolicy,
        ) -> Result<(), Error> {
            unreachable!()
        }

        fn psm_owner(&self, _psm: crate::Psm) -> Option<crate::OwnerId> {
            unreachable!()
        }

        fn set_psm_owner(&mut self, _psm: crate::Psm, _owner: crate::OwnerId) -> Result<(), Error> {
            unreachable!()
        }

        fn sdp_connect(&mut self, _now: Instant, _handle: ConnHandle) -> Result<(), Error> {
            self.sdp_result("sdp_connect")
        }

        fn sdp_disconnect(&mut self, _handle: ConnHandle) -> Result<(), Error> {
            self.sdp_result("sdp_disconnect")
        }

        fn sdp_search_attributes(
            &mut self,
            _handle: ConnHandle,
            _pattern: &[Uuid],
            _attributes: &[AttributeRange],
            _max_bytes: u16,
        ) -> Result<(), Error> {
            self.sdp_result("sdp_search_attributes")
        }

        fn sdp_continue(&mut self, _handle: ConnHandle) -> Result<(), Error> {
            self.sdp_result("sdp_continue")
        }

        fn sdp_connect_for(
            &mut self,
            _now: Instant,
            _handle: ConnHandle,
            owner: OwnerId,
        ) -> Result<(), Error> {
            self.sdp_owners.borrow_mut().push(owner);
            self.sdp_result("sdp_connect")
        }

        fn sdp_disconnect_for(&mut self, _handle: ConnHandle, owner: OwnerId) -> Result<(), Error> {
            self.sdp_owners.borrow_mut().push(owner);
            self.sdp_result("sdp_disconnect")
        }

        fn sdp_search_attributes_for(
            &mut self,
            _handle: ConnHandle,
            _pattern: &[Uuid],
            _attributes: &[AttributeRange],
            _max_bytes: u16,
            owner: OwnerId,
        ) -> Result<(), Error> {
            self.sdp_owners.borrow_mut().push(owner);
            self.sdp_result("sdp_search_attributes")
        }

        fn sdp_continue_for(&mut self, _handle: ConnHandle, owner: OwnerId) -> Result<(), Error> {
            self.sdp_owners.borrow_mut().push(owner);
            self.sdp_result("sdp_continue")
        }

        fn l2cap_owner(&self, _cid: ChannelId) -> Option<crate::OwnerId> {
            Some(crate::OwnerId::UNOWNED)
        }

        fn l2cap_set_owner(
            &mut self,
            _cid: ChannelId,
            _owner: crate::OwnerId,
        ) -> Result<(), Error> {
            unreachable!()
        }

        fn l2cap_connect_with_params(
            &mut self,
            _now: Instant,
            handle: ConnHandle,
            _psm: crate::Psm,
            _params: L2capChannelParams,
        ) -> Result<ChannelId, Error> {
            self.l2cap_result(handle.raw())?;
            ChannelId::new(0x0040 + handle.raw()).ok_or(Error::NoResources)
        }

        fn l2cap_accept_with_params(
            &mut self,
            _cid: ChannelId,
            _params: L2capChannelParams,
        ) -> Result<(), Error> {
            unreachable!()
        }

        fn l2cap_reject(
            &mut self,
            _cid: ChannelId,
            _result: ConnectionResult,
        ) -> Result<(), Error> {
            unreachable!()
        }

        fn l2cap_send(&mut self, cid: ChannelId, _data: &[u8]) -> Result<(), Error> {
            self.l2cap_result(cid.raw())
        }

        fn l2cap_disconnect(&mut self, cid: ChannelId) -> Result<(), Error> {
            self.l2cap_result(cid.raw())
        }

        fn sco_send(&mut self, _handle: ConnHandle, _data: &[u8]) -> Result<(), Error> {
            self.record("send");
            self.sco_result("send")?;
            if self.missing.get() {
                Err(Error::NotFound)
            } else {
                Ok(())
            }
        }

        fn setup_sco(
            &mut self,
            _now: Instant,
            _handle: ConnHandle,
            _params: ScoParams,
        ) -> Result<(), Error> {
            self.record("setup");
            self.sco_result("setup")?;
            if self.missing.get() {
                return Err(Error::NotFound);
            }
            if self.busy_setup.replace(false) {
                Err(Error::WouldBlock)
            } else {
                Ok(())
            }
        }

        fn accept_sco(
            &mut self,
            _now: Instant,
            _handle: ConnHandle,
            _params: ScoParams,
        ) -> Result<(), Error> {
            self.record("accept");
            self.sco_result("accept")?;
            if self.missing.get() {
                Err(Error::NotFound)
            } else {
                Ok(())
            }
        }

        fn reject_sco(
            &mut self,
            _handle: ConnHandle,
            _reason: HostRejectReason,
        ) -> Result<(), Error> {
            self.record("reject");
            self.sco_result("reject")?;
            if self.missing.get() {
                Err(Error::NotFound)
            } else {
                Ok(())
            }
        }

        fn disconnect_sco(&mut self, _handle: ConnHandle) -> Result<(), Error> {
            self.record("disconnect");
            self.sco_result("disconnect")?;
            if self.missing.get() {
                Err(Error::NotFound)
            } else {
                Ok(())
            }
        }
    }

    #[test]
    fn a_busy_sco_setup_is_retried_in_submission_order() {
        let now = Instant::from_micros(0);
        let handle = ConnHandle::new(1).unwrap();
        let params = ScoParams::default();
        let mut fake = Fake::default();
        fake.busy_setup.set(true);
        let mut pending = PendingSco::new();

        pending.setup(&mut fake, now, handle, params).unwrap();
        pending.disconnect(&mut fake, handle).unwrap();

        assert_eq!(&*fake.calls.borrow(), &["setup"]);
        assert!(!pending.is_empty());

        // The retry submits the deferred setup, then the queued disconnect.
        pending.retry(&mut fake, now).unwrap();
        assert_eq!(&*fake.calls.borrow(), &["setup", "setup", "disconnect"]);
        assert!(pending.is_empty());
    }

    #[test]
    fn a_missing_sco_link_is_treated_as_done() {
        let now = Instant::from_micros(0);
        let handle = ConnHandle::new(1).unwrap();
        let params = ScoParams::default();
        let mut fake = Fake::default();
        fake.missing.set(true);
        let mut pending = PendingSco::new();

        pending.setup(&mut fake, now, handle, params).unwrap();
        pending.accept(&mut fake, now, handle, params).unwrap();
        pending
            .reject(
                &mut fake,
                handle,
                HostRejectReason::REJECTED_DUE_TO_LIMITED_RESOURCES,
            )
            .unwrap();
        pending.disconnect(&mut fake, handle).unwrap();
        assert!(pending.is_empty());
    }

    #[test]
    fn a_failed_connect_keeps_the_rest_of_the_queue() {
        let now = Instant::from_micros(0);
        let params = L2capChannelParams::basic(672);
        let mut fake = Fake::default();
        let mut pending = PendingL2cap::new();
        for raw in 1..=3 {
            let handle = ConnHandle::new(raw).unwrap();
            pending
                .connect(&mut fake, now, handle, 0x0011, params)
                .unwrap();
        }

        fake.l2cap_mode.set(L2capMode::Serve);
        fake.l2cap_failing.set(Some(1));
        fake.l2cap_attempts.borrow_mut().clear();
        assert_eq!(pending.retry(&mut fake, now), Err(Error::Unsupported));
        // Only the failing handle was attempted; the other two stay queued.
        assert_eq!(&*fake.l2cap_attempts.borrow(), &[1]);
        assert!(!pending.is_empty());

        fake.l2cap_failing.set(None);
        fake.l2cap_attempts.borrow_mut().clear();
        pending.retry(&mut fake, now).unwrap();
        assert_eq!(&*fake.l2cap_attempts.borrow(), &[2, 3]);
        assert!(pending.is_empty());
    }

    #[test]
    fn a_failed_disconnect_keeps_the_rest_of_the_queue() {
        let now = Instant::from_micros(0);
        let mut fake = Fake::default();
        let mut pending = PendingL2cap::new();
        for raw in [0x0040, 0x0041, 0x0042] {
            let cid = ChannelId::new(raw).unwrap();
            pending.disconnect(&mut fake, cid).unwrap();
        }

        fake.l2cap_mode.set(L2capMode::Serve);
        fake.l2cap_failing.set(Some(0x0040));
        fake.l2cap_attempts.borrow_mut().clear();
        assert_eq!(pending.retry(&mut fake, now), Err(Error::Unsupported));
        assert_eq!(&*fake.l2cap_attempts.borrow(), &[0x0040]);
        assert!(!pending.is_empty());

        fake.l2cap_failing.set(None);
        fake.l2cap_attempts.borrow_mut().clear();
        pending.retry(&mut fake, now).unwrap();
        assert_eq!(&*fake.l2cap_attempts.borrow(), &[0x0041, 0x0042]);
        assert!(pending.is_empty());
    }

    #[test]
    fn a_failed_send_keeps_the_rest_of_the_queue() {
        let now = Instant::from_micros(0);
        let mut fake = Fake::default();
        let mut pending = PendingL2cap::new();
        // The bounded build holds two deferred sends, so queue the maximum.
        for raw in [0x0040, 0x0041] {
            let cid = ChannelId::new(raw).unwrap();
            pending.send(&mut fake, cid, &[raw as u8]).unwrap();
        }

        fake.l2cap_mode.set(L2capMode::Serve);
        fake.l2cap_failing.set(Some(0x0040));
        fake.l2cap_attempts.borrow_mut().clear();
        assert_eq!(pending.retry(&mut fake, now), Err(Error::Unsupported));
        assert_eq!(&*fake.l2cap_attempts.borrow(), &[0x0040]);
        assert!(!pending.is_empty());

        fake.l2cap_failing.set(None);
        fake.l2cap_attempts.borrow_mut().clear();
        pending.retry(&mut fake, now).unwrap();
        assert_eq!(&*fake.l2cap_attempts.borrow(), &[0x0041]);
        assert!(pending.is_empty());
    }

    #[test]
    fn a_send_waits_behind_the_deferred_send_of_its_channel() {
        let now = Instant::from_micros(0);
        let cid = ChannelId::new(0x0040).unwrap();
        let mut fake = Fake::default();
        let mut pending = PendingL2cap::new();
        pending.send(&mut fake, cid, &[1]).unwrap();

        // The channel has room again before the deferred SDU is retried.
        fake.l2cap_mode.set(L2capMode::Serve);
        fake.l2cap_attempts.borrow_mut().clear();
        pending.send(&mut fake, cid, &[2]).unwrap();
        assert!(fake.l2cap_attempts.borrow().is_empty());

        pending.retry(&mut fake, now).unwrap();
        assert_eq!(&*fake.l2cap_attempts.borrow(), &[0x0040, 0x0040]);
        assert!(pending.is_empty());
    }

    #[test]
    fn a_busy_channel_does_not_hold_up_another() {
        let now = Instant::from_micros(0);
        let mut fake = Fake::default();
        let mut pending = PendingL2cap::new();
        for raw in [0x0040, 0x0041] {
            let cid = ChannelId::new(raw).unwrap();
            pending.send(&mut fake, cid, &[raw as u8]).unwrap();
        }

        fake.l2cap_mode.set(L2capMode::Serve);
        fake.l2cap_busy.set(Some(0x0040));
        fake.l2cap_attempts.borrow_mut().clear();
        pending.retry(&mut fake, now).unwrap();
        assert_eq!(&*fake.l2cap_attempts.borrow(), &[0x0040, 0x0041]);

        fake.l2cap_busy.set(None);
        fake.l2cap_attempts.borrow_mut().clear();
        pending.retry(&mut fake, now).unwrap();
        assert_eq!(&*fake.l2cap_attempts.borrow(), &[0x0040]);
        assert!(pending.is_empty());
    }

    /// A facade with this many SDUs queued for one channel.
    struct Source(usize);

    impl ActionSource for Source {
        type Action<'a> = L2capAction<'a>;

        fn poll_action(&mut self) -> Option<L2capAction<'_>> {
            self.0 = self.0.checked_sub(1)?;
            Some(L2capAction::Send {
                cid: ChannelId::new(0x0040).unwrap(),
                data: &[0],
            })
        }
    }

    #[test]
    fn a_busy_channel_leaves_the_actions_in_the_facade() {
        let now = Instant::from_micros(0);
        let mut fake = Fake::default();
        let mut pending = PendingActions::new();
        let mut source = Source(8);
        for _ in 0..3 {
            drive(&mut source, &mut fake, now, &mut pending).unwrap();
        }
        assert_eq!(source.0, 7, "one SDU is deferred and the others wait");

        fake.l2cap_mode.set(L2capMode::Serve);
        fake.l2cap_attempts.borrow_mut().clear();
        drive(&mut source, &mut fake, now, &mut pending).unwrap();
        assert_eq!(source.0, 0);
        assert_eq!(fake.l2cap_attempts.borrow().len(), 8);
        assert!(pending.is_empty());
    }

    #[test]
    fn a_facade_hears_that_its_action_was_applied() {
        /// Counts the actions that were handed out and those that were applied.
        struct Counting(usize, usize);

        impl ActionSource for Counting {
            type Action<'a> = L2capAction<'a>;

            fn poll_action(&mut self) -> Option<L2capAction<'_>> {
                self.0 += 1;
                let cid = ChannelId::new(0x0040 + u16::try_from(self.0).unwrap()).unwrap();
                (self.0 <= 3).then_some(L2capAction::Send { cid, data: &[0] })
            }

            fn action_applied(&mut self) {
                self.1 += 1;
            }
        }

        let now = Instant::from_micros(0);
        let mut fake = Fake::default();
        fake.l2cap_mode.set(L2capMode::Serve);
        fake.l2cap_failing.set(Some(0x0042));
        let mut pending = PendingActions::new();
        let mut facade = Counting(0, 0);
        let result = drive(&mut facade, &mut fake, now, &mut pending);
        assert_eq!(result, Err(Error::Unsupported));
        assert_eq!((facade.0, facade.1), (2, 1), "the second action failed");

        // A deferred action counts as applied, because the queue has it.
        fake.l2cap_busy.set(Some(0x0043));
        drive(&mut facade, &mut fake, now, &mut pending).unwrap();
        assert_eq!((facade.0, facade.1), (3, 2));
        assert!(!pending.is_empty());
    }

    #[test]
    fn a_failed_sco_control_keeps_the_rest_of_the_queue() {
        let now = Instant::from_micros(0);
        let handle = ConnHandle::new(1).unwrap();
        let params = ScoParams::default();
        let mut fake = Fake::default();
        fake.sco_defer.set(true);
        let mut pending = PendingSco::new();

        pending.setup(&mut fake, now, handle, params).unwrap();
        pending.disconnect(&mut fake, handle).unwrap();

        fake.sco_defer.set(false);
        fake.sco_fail.set(Some("setup"));
        fake.calls.borrow_mut().clear();
        assert_eq!(pending.retry(&mut fake, now), Err(Error::Unsupported));
        // Only the failing setup was attempted; the disconnect stays queued.
        assert_eq!(&*fake.calls.borrow(), &["setup"]);
        assert!(!pending.is_empty());

        fake.sco_fail.set(None);
        fake.calls.borrow_mut().clear();
        pending.retry(&mut fake, now).unwrap();
        assert_eq!(&*fake.calls.borrow(), &["disconnect"]);
        assert!(pending.is_empty());
    }

    #[test]
    fn a_failed_sco_send_keeps_the_rest_of_the_queue() {
        let now = Instant::from_micros(0);
        let handle = ConnHandle::new(1).unwrap();
        let mut fake = Fake::default();
        fake.sco_defer.set(true);
        let mut pending = PendingSco::new();

        pending.send(&mut fake, handle, &[0x01]).unwrap();
        pending.send(&mut fake, handle, &[0x02]).unwrap();

        fake.sco_defer.set(false);
        fake.sco_fail.set(Some("send"));
        fake.calls.borrow_mut().clear();
        assert_eq!(pending.retry(&mut fake, now), Err(Error::Unsupported));
        assert_eq!(&*fake.calls.borrow(), &["send"]);
        assert!(!pending.is_empty());

        fake.sco_fail.set(None);
        fake.calls.borrow_mut().clear();
        pending.retry(&mut fake, now).unwrap();
        assert_eq!(&*fake.calls.borrow(), &["send"]);
        assert!(pending.is_empty());
    }

    #[test]
    fn owner_tagged_sdp_connects_are_distinct_and_preserve_order() {
        let now = Instant::from_micros(0);
        let handle = ConnHandle::new(1).unwrap();
        let first = OwnerId::new(1);
        let second = OwnerId::new(2);
        let mut fake = Fake::default();
        fake.sdp_defer.set(true);
        let mut pending = PendingSdp::new();

        pending.connect_for(&mut fake, now, handle, first).unwrap();
        pending.connect_for(&mut fake, now, handle, first).unwrap();
        pending.connect_for(&mut fake, now, handle, second).unwrap();

        fake.sdp_defer.set(false);
        fake.sdp_owners.borrow_mut().clear();
        pending.retry(&mut fake, now).unwrap();
        assert_eq!(
            &*fake.sdp_owners.borrow(),
            &[first, second],
            "same-owner connects are deduplicated while another owner stays queued"
        );
        assert!(pending.is_empty());
    }

    #[test]
    fn owner_tagged_sdp_requests_reach_the_host() {
        let now = Instant::from_micros(0);
        let handle = ConnHandle::new(1).unwrap();
        let pattern = [Uuid::Uuid16(0x1101)];
        let attributes = [AttributeRange::single(0x0000)];
        let owner = OwnerId::new(7);
        let mut fake = Fake::default();
        let mut pending = PendingSdp::new();

        pending
            .search_attributes_for(&mut fake, now, handle, &pattern, &attributes, 672, owner)
            .unwrap();
        pending
            .continue_transaction_for(&mut fake, now, handle, owner)
            .unwrap();
        pending.disconnect_for(&mut fake, handle, owner).unwrap();
        assert_eq!(&*fake.sdp_owners.borrow(), &[owner, owner, owner]);
    }

    #[test]
    fn a_failed_sdp_connect_keeps_the_rest_of_the_queue() {
        let now = Instant::from_micros(0);
        let mut fake = Fake::default();
        fake.sdp_defer.set(true);
        let mut pending = PendingSdp::new();
        for raw in 1..=3 {
            let handle = ConnHandle::new(raw).unwrap();
            pending.connect(&mut fake, now, handle).unwrap();
        }

        fake.sdp_defer.set(false);
        fake.sdp_fail.set(Some("sdp_connect"));
        fake.calls.borrow_mut().clear();
        assert_eq!(pending.retry(&mut fake, now), Err(Error::Unsupported));
        // Only the first connect was attempted; the other two stay queued.
        assert_eq!(&*fake.calls.borrow(), &["sdp_connect"]);
        assert!(!pending.is_empty());

        fake.sdp_fail.set(None);
        fake.calls.borrow_mut().clear();
        pending.retry(&mut fake, now).unwrap();
        assert_eq!(&*fake.calls.borrow(), &["sdp_connect", "sdp_connect"]);
        assert!(pending.is_empty());
    }

    #[test]
    fn a_deferred_sdp_search_and_continue_are_retried() {
        let now = Instant::from_micros(0);
        let handle = ConnHandle::new(1).unwrap();
        let pattern = [Uuid::Uuid16(0x1101)];
        let attributes = [AttributeRange::single(0x0000)];
        let mut fake = Fake::default();
        fake.sdp_defer.set(true);
        let mut pending = PendingSdp::new();

        pending
            .search_attributes(&mut fake, now, handle, &pattern, &attributes, 672)
            .unwrap();
        pending
            .continue_transaction(&mut fake, now, handle)
            .unwrap();
        assert!(!pending.is_empty());

        fake.sdp_defer.set(false);
        fake.calls.borrow_mut().clear();
        pending.retry(&mut fake, now).unwrap();
        assert_eq!(
            &*fake.calls.borrow(),
            &["sdp_search_attributes", "sdp_continue"]
        );
        assert!(pending.is_empty());
    }

    #[test]
    fn a_failed_sdp_disconnect_keeps_the_rest_of_the_queue() {
        let now = Instant::from_micros(0);
        let mut fake = Fake::default();
        fake.sdp_defer.set(true);
        let mut pending = PendingSdp::new();
        for raw in 1..=3 {
            let handle = ConnHandle::new(raw).unwrap();
            pending.disconnect(&mut fake, handle).unwrap();
        }

        fake.sdp_defer.set(false);
        fake.sdp_fail.set(Some("sdp_disconnect"));
        fake.calls.borrow_mut().clear();
        assert_eq!(pending.retry(&mut fake, now), Err(Error::Unsupported));
        assert_eq!(&*fake.calls.borrow(), &["sdp_disconnect"]);
        assert!(!pending.is_empty());

        fake.sdp_fail.set(None);
        fake.calls.borrow_mut().clear();
        pending.retry(&mut fake, now).unwrap();
        assert_eq!(&*fake.calls.borrow(), &["sdp_disconnect", "sdp_disconnect"]);
        assert!(pending.is_empty());
    }
}
