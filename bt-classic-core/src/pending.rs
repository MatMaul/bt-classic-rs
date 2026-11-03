//! Bounded retry queues for applications that apply profile actions.
//!
//! Profile facades emit one action at a time and rely on the caller to retry an
//! operation that returned [`Error::WouldBlock`].
//! These queues keep the operations that could not be submitted, so an
//! application can drain them on the next service pass. Every queue has a
//! fixed capacity; a full queue reports [`Error::NoResources`].
//!
//! [`PendingActions`] bundles the three queues that profile actions use.
//! The queues are convenience wrappers for [`crate::DefaultStack`] and the reachable
//! profile action payload sizes. Applications with a custom stack
//! configuration can apply the same retry policy directly.

use crate::collections::Deque;

use crate::{ChannelId, ConnHandle, Error, Instant, L2capChannelParams, StackOps};

const MAX_PENDING_CONNECTS: usize = 4;
const MAX_PENDING_DISCONNECTS: usize = 4;
const MAX_PENDING_SENDS: usize = 4;
const MAX_PENDING_SDU: usize = 672;
const MAX_PENDING_SCO_SENDS: usize = 8;
const MAX_PENDING_SCO_PACKET: usize = 64;
const MAX_PENDING_SDP: usize = 8;

/// Deferred L2CAP connections, sends, and disconnects.
///
/// The SDU capacity matches [`crate::DefaultStack`]'s `L2CAP_MTU`. A larger SDU for a
/// custom stack configuration is reported as `NoResources`.
#[derive(Debug, Default)]
pub struct PendingL2cap {
    connects: Deque<(ConnHandle, u16, L2capChannelParams), MAX_PENDING_CONNECTS>,
    sends: Deque<(ChannelId, crate::collections::Vec<u8, MAX_PENDING_SDU>), MAX_PENDING_SENDS>,
    disconnects: Deque<ChannelId, MAX_PENDING_DISCONNECTS>,
}

impl PendingL2cap {
    /// Creates an empty queue.
    pub const fn new() -> Self {
        Self {
            connects: Deque::new(),
            sends: Deque::new(),
            disconnects: Deque::new(),
        }
    }

    /// Returns whether any operation is still deferred.
    pub fn is_empty(&self) -> bool {
        self.connects.is_empty() && self.sends.is_empty() && self.disconnects.is_empty()
    }

    /// Opens a channel or queues the request for a later retry.
    pub fn connect(
        &mut self,
        stack: &mut impl StackOps,
        now: Instant,
        handle: ConnHandle,
        psm: u16,
        params: L2capChannelParams,
    ) -> Result<(), Error> {
        match stack.l2cap_connect_with_params(now, handle, psm, params) {
            Ok(_) | Err(Error::NotFound) => Ok(()),
            Err(Error::WouldBlock) => self
                .connects
                .push_back((handle, psm, params))
                .map_err(|_| Error::NoResources),
            Err(error) => Err(error),
        }
    }

    /// Sends one SDU or queues it for a later retry.
    pub fn send(
        &mut self,
        stack: &mut impl StackOps,
        cid: ChannelId,
        data: &[u8],
    ) -> Result<(), Error> {
        match stack.l2cap_send(cid, data) {
            Ok(()) | Err(Error::NotFound) => Ok(()),
            Err(Error::WouldBlock) => {
                let mut copy = crate::collections::Vec::new();
                copy.extend_from_slice(data)
                    .map_err(|_| Error::NoResources)?;
                self.sends
                    .push_back((cid, copy))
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
    pub fn disconnect(&mut self, stack: &mut impl StackOps, cid: ChannelId) -> Result<(), Error> {
        match stack.l2cap_disconnect(cid) {
            Ok(()) | Err(Error::NotFound) => Ok(()),
            Err(Error::WouldBlock) => self
                .disconnects
                .push_back(cid)
                .map_err(|_| Error::NoResources),
            Err(error) => Err(error),
        }
    }

    /// Retries every deferred operation that can make progress.
    pub fn retry(&mut self, stack: &mut impl StackOps, now: Instant) -> Result<(), Error> {
        let mut connects = core::mem::take(&mut self.connects);
        while let Some((handle, psm, params)) = connects.pop_front() {
            match stack.l2cap_connect_with_params(now, handle, psm, params) {
                Ok(_) | Err(Error::NotFound) => {}
                Err(Error::WouldBlock) => self
                    .connects
                    .push_back((handle, psm, params))
                    .map_err(|_| Error::NoResources)?,
                Err(error) => return Err(error),
            }
        }

        let mut disconnects = core::mem::take(&mut self.disconnects);
        while let Some(cid) = disconnects.pop_front() {
            match stack.l2cap_disconnect(cid) {
                Ok(()) | Err(Error::NotFound) => {}
                Err(Error::WouldBlock) => self
                    .disconnects
                    .push_back(cid)
                    .map_err(|_| Error::NoResources)?,
                Err(error) => return Err(error),
            }
        }

        // Stop at the first busy channel so SDUs keep their submission order.
        let mut sends = core::mem::take(&mut self.sends);
        let mut blocked = false;
        while let Some((cid, data)) = sends.pop_front() {
            match stack.l2cap_send(cid, &data) {
                Ok(()) | Err(Error::NotFound) => {}
                Err(Error::WouldBlock) => {
                    self.sends
                        .push_back((cid, data))
                        .map_err(|_| Error::NoResources)?;
                    blocked = true;
                    break;
                }
                Err(Error::UnexpectedEvent) => {}
                Err(error) => return Err(error),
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

/// Deferred SCO sends.
///
/// The packet capacity is the largest HCI SCO payload accepted by
/// [`crate::DefaultStack`].
#[derive(Debug, Default)]
pub struct PendingSco {
    sends: Deque<
        (
            ConnHandle,
            crate::collections::Vec<u8, MAX_PENDING_SCO_PACKET>,
        ),
        MAX_PENDING_SCO_SENDS,
    >,
}

impl PendingSco {
    /// Creates an empty queue.
    pub const fn new() -> Self {
        Self {
            sends: Deque::new(),
        }
    }

    /// Returns whether any packet is deferred.
    pub fn is_empty(&self) -> bool {
        self.sends.is_empty()
    }

    /// Sends one SCO packet or queues it for a later retry.
    pub fn send(
        &mut self,
        stack: &mut impl StackOps,
        handle: ConnHandle,
        data: &[u8],
    ) -> Result<(), Error> {
        match stack.sco_send(handle, data) {
            Ok(()) | Err(Error::NotFound) => Ok(()),
            Err(Error::WouldBlock) => {
                let mut copy = crate::collections::Vec::new();
                copy.extend_from_slice(data)
                    .map_err(|_| Error::NoResources)?;
                self.sends
                    .push_back((handle, copy))
                    .map_err(|_| Error::NoResources)
            }
            Err(error) => Err(error),
        }
    }

    /// Retries deferred SCO packets.
    pub fn retry(&mut self, stack: &mut impl StackOps) -> Result<(), Error> {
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
                Err(error) => return Err(error),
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

/// Deferred SDP channel connects and disconnects.
///
/// The core allows one SDP client per link, so an SDP connect that races
/// another profile is queued here instead of being retried by the application.
/// Handles are deduplicated.
#[derive(Debug, Default)]
pub struct PendingSdp {
    connects: Deque<ConnHandle, MAX_PENDING_SDP>,
    disconnects: Deque<ConnHandle, MAX_PENDING_SDP>,
}

impl PendingSdp {
    /// Creates an empty queue.
    pub const fn new() -> Self {
        Self {
            connects: Deque::new(),
            disconnects: Deque::new(),
        }
    }

    /// Returns whether any operation is deferred.
    pub fn is_empty(&self) -> bool {
        self.connects.is_empty() && self.disconnects.is_empty()
    }

    /// Opens an SDP channel or queues the request for a later retry.
    pub fn connect(
        &mut self,
        stack: &mut impl StackOps,
        now: Instant,
        handle: ConnHandle,
    ) -> Result<(), Error> {
        match stack.sdp_connect(now, handle) {
            Ok(()) | Err(Error::NotFound) => Ok(()),
            Err(Error::WouldBlock) => {
                if !self.connects.iter().any(|queued| *queued == handle) {
                    self.connects
                        .push_back(handle)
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
        stack: &mut impl StackOps,
        handle: ConnHandle,
    ) -> Result<(), Error> {
        match stack.sdp_disconnect(handle) {
            Ok(()) | Err(Error::NotFound) => Ok(()),
            Err(Error::WouldBlock) => {
                if !self.disconnects.iter().any(|queued| *queued == handle) {
                    self.disconnects
                        .push_back(handle)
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
    /// reused by a queued connect on the same service pass.
    pub fn retry(&mut self, stack: &mut impl StackOps, now: Instant) -> Result<(), Error> {
        let mut disconnects = core::mem::take(&mut self.disconnects);
        while let Some(handle) = disconnects.pop_front() {
            match stack.sdp_disconnect(handle) {
                Ok(()) | Err(Error::NotFound) => {}
                Err(Error::WouldBlock) => self
                    .disconnects
                    .push_back(handle)
                    .map_err(|_| Error::NoResources)?,
                Err(error) => return Err(error),
            }
        }

        let mut connects = core::mem::take(&mut self.connects);
        while let Some(handle) = connects.pop_front() {
            match stack.sdp_connect(now, handle) {
                Ok(()) | Err(Error::NotFound) => {}
                Err(Error::WouldBlock) => self
                    .connects
                    .push_back(handle)
                    .map_err(|_| Error::NoResources)?,
                Err(error) => return Err(error),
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
    /// Deferred SCO sends.
    pub sco: PendingSco,
    /// Deferred SDP operations.
    pub sdp: PendingSdp,
}

impl PendingActions {
    /// Creates empty queues.
    pub const fn new() -> Self {
        Self {
            l2cap: PendingL2cap::new(),
            sco: PendingSco::new(),
            sdp: PendingSdp::new(),
        }
    }

    /// Returns whether any operation is deferred.
    pub fn is_empty(&self) -> bool {
        self.l2cap.is_empty() && self.sco.is_empty() && self.sdp.is_empty()
    }

    /// Retries every deferred operation that can make progress.
    pub fn retry(&mut self, stack: &mut impl StackOps, now: Instant) -> Result<(), Error> {
        self.sdp.retry(stack, now)?;
        self.l2cap.retry(stack, now)?;
        self.sco.retry(stack)
    }
}
