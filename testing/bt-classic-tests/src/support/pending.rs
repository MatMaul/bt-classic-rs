//! Backpressure queues shared by the simulated and live harnesses.
//!
//! Profile facades emit one action at a time and rely on the application to
//! retry an operation that returned [`Error::WouldBlock`].
//! Both harnesses need the same deferral and retry policy, so it lives here.

use std::collections::VecDeque;

use bt_classic_core::{ChannelId, DefaultHost, L2capChannelParams, PendingSdp, Psm};
use bt_core::{ConnHandle, Error, Instant};

/// Deferred L2CAP connections, sends, and disconnects.
#[derive(Debug, Default)]
pub struct PendingL2cap {
    /// Connections that returned `WouldBlock`.
    pub connects: Vec<(ConnHandle, Psm, L2capChannelParams)>,
    /// SDUs that returned `WouldBlock`, in submission order.
    pub sends: VecDeque<(ChannelId, Vec<u8>)>,
    /// Disconnects that returned `WouldBlock`.
    pub disconnects: Vec<ChannelId>,
    /// SDP operations that returned `WouldBlock`.
    pub sdp: PendingSdp,
}

impl PendingL2cap {
    /// Returns whether any operation is still deferred.
    pub fn is_empty(&self) -> bool {
        self.connects.is_empty()
            && self.sends.is_empty()
            && self.disconnects.is_empty()
            && self.sdp.is_empty()
    }

    /// Opens a channel or queues the request for a later retry.
    pub fn connect(
        &mut self,
        stack: &mut DefaultHost,
        now: Instant,
        handle: ConnHandle,
        psm: Psm,
        params: L2capChannelParams,
    ) -> Result<(), String> {
        match stack.l2cap_connect_with_params(now, handle, psm, params) {
            Ok(_) | Err(Error::NotFound) => Ok(()),
            Err(Error::WouldBlock) => {
                self.connects.push((handle, psm, params));
                Ok(())
            }
            Err(error) => Err(format!("outbound L2CAP connect failed: {error:?}")),
        }
    }

    /// Sends one SDU or queues it for a later retry.
    pub fn send(
        &mut self,
        stack: &mut DefaultHost,
        cid: ChannelId,
        data: &[u8],
    ) -> Result<(), String> {
        match stack.l2cap_send(cid, data) {
            Ok(()) | Err(Error::NotFound) => Ok(()),
            Err(Error::WouldBlock) => {
                self.sends.push_back((cid, data.to_vec()));
                Ok(())
            }
            Err(Error::UnexpectedEvent) => {
                // The peer closed the channel while a frame was queued. That
                // is teardown, not a protocol failure.
                Ok(())
            }
            Err(error) => Err(format!("L2CAP send failed: {error:?}")),
        }
    }

    /// Disconnects a channel or queues the request for a later retry.
    pub fn disconnect(&mut self, stack: &mut DefaultHost, cid: ChannelId) -> Result<(), String> {
        match stack.l2cap_disconnect(cid) {
            Ok(()) | Err(Error::NotFound) => Ok(()),
            Err(Error::WouldBlock) => {
                self.disconnects.push(cid);
                Ok(())
            }
            Err(error) => Err(format!("L2CAP disconnect failed: {error:?}")),
        }
    }

    /// Retries every deferred operation that can make progress.
    pub fn retry(&mut self, stack: &mut DefaultHost, now: Instant) -> Result<(), String> {
        self.sdp
            .retry(stack, now)
            .map_err(|error| format!("deferred SDP operation failed: {error:?}"))?;

        let connects = std::mem::take(&mut self.connects);
        for (handle, psm, params) in connects {
            match stack.l2cap_connect_with_params(now, handle, psm, params) {
                Ok(_) | Err(Error::NotFound) => {}
                Err(Error::WouldBlock) => self.connects.push((handle, psm, params)),
                Err(error) => return Err(format!("outbound L2CAP connect failed: {error:?}")),
            }
        }

        let disconnects = std::mem::take(&mut self.disconnects);
        for cid in disconnects {
            match stack.l2cap_disconnect(cid) {
                Ok(()) | Err(Error::NotFound) => {}
                Err(Error::WouldBlock) => self.disconnects.push(cid),
                Err(error) => return Err(format!("L2CAP disconnect failed: {error:?}")),
            }
        }

        while let Some((cid, data)) = self.sends.pop_front() {
            match stack.l2cap_send(cid, &data) {
                Ok(()) | Err(Error::NotFound) => {}
                Err(Error::WouldBlock) => {
                    self.sends.push_front((cid, data));
                    break;
                }
                Err(Error::UnexpectedEvent) => {}
                Err(error) => return Err(format!("L2CAP send failed: {error:?}")),
            }
        }

        Ok(())
    }
}

/// Deferred SCO sends, plus an optional capture of every submission.
#[derive(Debug, Default)]
pub struct PendingSco {
    /// SCO/eSCO packets that returned `WouldBlock`.
    pub sends: VecDeque<(ConnHandle, Vec<u8>)>,
    /// Every submitted packet, in order, when capture is enabled.
    ///
    /// The simulated harness needs this because the two stacks do not share a
    /// controller SCO queue; it replays the bytes into the peer profile.
    pub captured: VecDeque<Vec<u8>>,
    capture: bool,
}

impl PendingSco {
    /// Returns whether any packet is deferred or captured.
    pub fn is_empty(&self) -> bool {
        self.sends.is_empty() && self.captured.is_empty()
    }

    /// Creates a queue that optionally records every submitted payload.
    pub const fn new(capture: bool) -> Self {
        Self {
            sends: VecDeque::new(),
            captured: VecDeque::new(),
            capture,
        }
    }

    /// Sends one SCO packet or queues it for a later retry.
    pub fn send(
        &mut self,
        stack: &mut DefaultHost,
        handle: ConnHandle,
        data: &[u8],
    ) -> Result<(), String> {
        if self.capture {
            self.captured.push_back(data.to_vec());
        }
        match stack.sco_send(handle, data) {
            Ok(()) | Err(Error::NotFound) => Ok(()),
            Err(Error::WouldBlock) => {
                self.sends.push_back((handle, data.to_vec()));
                Ok(())
            }
            Err(error) => Err(format!("cannot send SCO data: {error:?}")),
        }
    }

    /// Retries deferred SCO packets.
    pub fn retry(&mut self, stack: &mut DefaultHost) -> Result<(), String> {
        while let Some((handle, data)) = self.sends.pop_front() {
            match stack.sco_send(handle, &data) {
                Ok(()) | Err(Error::NotFound) => {}
                Err(Error::WouldBlock) => {
                    self.sends.push_front((handle, data));
                    break;
                }
                Err(error) => return Err(format!("cannot send SCO data: {error:?}")),
            }
        }
        Ok(())
    }
}
