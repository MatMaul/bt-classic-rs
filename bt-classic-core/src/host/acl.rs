use super::*;
use bt_core::trace;

impl<
    const MAX_CONNECTIONS: usize,
    const MAX_L2CAP_CHANNELS: usize,
    const ACL_MTU: usize,
    const L2CAP_MTU: usize,
    const MAX_EVENTS: usize,
    const SCO_MTU: usize,
    const MAX_DEVICES: usize,
> Host<MAX_CONNECTIONS, MAX_L2CAP_CHANNELS, ACL_MTU, L2CAP_MTU, MAX_EVENTS, SCO_MTU, MAX_DEVICES>
{
    /// Returns the next ACL fragment to send, if controller ACL credit is
    /// available.
    ///
    /// The controller's advertised `Total_Num_ACL_Data_Packets` is the
    /// host-to-controller credit limit (Core Vol 4 Part E §4.1.1). It is
    /// independent of `Set Controller To Host Flow Control`, which enables
    /// flow control in the opposite direction.
    ///
    /// `out` must have room for the next fragment; see
    /// [`Self::max_acl_fragment`]. Raw queued messages are drained first, then
    /// pending L2CAP PDUs. A message larger than `out` is split and subsequent
    /// fragments use [`PbFlag::Continuing`].
    pub fn poll_acl<'a>(&'a mut self, out: &'a mut [u8]) -> Option<AclTx<'a>> {
        if self.hci.acl_total_packets == 0 || self.hci.acl_outstanding >= self.hci.acl_total_packets
        {
            return None;
        }

        let max = self.max_acl_fragment().min(out.len());
        if max == 0 {
            return None;
        }

        #[cfg(feature = "raw-acl")]
        if let Some((handle, pb, len)) = Self::poll_raw_acl(&mut self.acl_tx, out, max) {
            self.note_acl_sent(handle);
            trace!(
                "hci",
                "tx acl",
                u16("handle", handle.raw()),
                text(if pb.is_first() { "first" } else { "continuing" }),
                hex(&out[..len])
            );
            return Some(AclTx {
                handle,
                pb,
                data: &out[..len],
            });
        }

        let tx = self.l2cap.poll_tx(out, max, self.now);
        // Effects produced while resuming retained inbound commands from the TX
        // path are delivered even when this poll produced no fragment.
        let deferred = self.l2cap.take_deferred_effects();
        self.push_l2cap_effects(deferred);
        let tx = tx?;
        self.note_acl_sent(tx.handle);
        trace!(
            "hci",
            "tx acl",
            u16("handle", tx.handle.raw()),
            text(if tx.pb.is_first() {
                "first"
            } else {
                "continuing"
            }),
            hex(&out[..tx.len])
        );
        if let Some(cid) = tx.completed {
            let owner = self
                .l2cap
                .channel(cid)
                .map_or(OwnerId::UNOWNED, |info| info.owner);
            self.push_event(EventMeta::L2capTxReady { cid, owner });
        }

        Some(AclTx {
            handle: tx.handle,
            pb: tx.pb,
            data: &out[..tx.len],
        })
    }

    #[cfg(feature = "raw-acl")]
    fn poll_raw_acl(
        state: &mut AclTxState<ACL_MTU>,
        out: &mut [u8],
        max: usize,
    ) -> Option<(ConnHandle, PbFlag, usize)> {
        let pending = state.queue.front_mut()?;
        let remaining = pending.data.len() - pending.offset;
        let len = remaining.min(max);
        let pb = if pending.offset == 0 {
            match pending.pb {
                // `Complete` is a host-side whole-PDU convenience and
                // `Reserved` is the invalid `0b11` wire value; raw ACL packets
                // are point-to-point, so both resolve to the non-flushable
                // first-fragment flag instead of emitting `0b11`.
                PbFlag::Complete | PbFlag::Reserved => PbFlag::FirstNonFlushable,
                pb => pb,
            }
        } else {
            PbFlag::Continuing
        };
        let handle = pending.handle;

        out[..len].copy_from_slice(&pending.data[pending.offset..pending.offset + len]);
        pending.offset += len;
        if pending.offset == pending.data.len() {
            state.queue.pop_front();
        }

        Some((handle, pb, len))
    }

    fn note_acl_sent(&mut self, handle: ConnHandle) {
        self.hci.acl_outstanding = self.hci.acl_outstanding.saturating_add(1);
        if let Some(connection) = self.gap.connection_mut(handle) {
            connection.outstanding_acl = connection.outstanding_acl.saturating_add(1);
        }
    }

    /// Returns the current maximum ACL fragment size.
    #[must_use]
    pub fn max_acl_fragment(&self) -> usize {
        let runtime = if self.hci.acl_mtu == 0 {
            ACL_MTU
        } else {
            usize::from(self.hci.acl_mtu)
        };
        runtime.min(ACL_MTU)
    }

    /// Queues a raw ACL payload for transmission.
    ///
    /// Only available with the `raw-acl` feature. This is a low-level escape
    /// hatch for adapters and tests; higher-level code should normally use the
    /// L2CAP or profile APIs. The payload is split according to
    /// [`Self::max_acl_fragment`] when polled.
    ///
    /// Returns [`Error::InvalidParameter`] for a reserved connection handle or
    /// [`PbFlag::Reserved`] (`0b11`), which Vol 4 Part E §5.4.2 does not allow
    /// on the wire. [`PbFlag::Complete`] is accepted as the host-side
    /// whole-PDU flag and is emitted as [`PbFlag::FirstNonFlushable`] by
    /// [`Self::poll_acl`]. Queued raw data belongs to the controller session:
    /// [`Self::retry_init`] discards it together with the links `HCI_Reset`
    /// removes.
    #[cfg(feature = "raw-acl")]
    pub fn queue_acl(&mut self, handle: ConnHandle, pb: PbFlag, data: &[u8]) -> Result<(), Error> {
        if handle.is_reserved() || pb.is_reserved() {
            return Err(Error::InvalidParameter);
        }
        if data.len() > ACL_MTU {
            return Err(Error::BufferTooSmall);
        }

        let mut payload = Vec::new();
        payload
            .extend_from_slice(data)
            .map_err(|_| Error::BufferTooSmall)?;
        self.acl_tx
            .queue
            .push_back(PendingAcl {
                handle,
                pb,
                data: payload,
                offset: 0,
            })
            .map_err(|_| Error::NoResources)
    }
}

#[cfg(feature = "raw-acl")]
pub(super) struct AclTxState<const ACL_MTU: usize> {
    queue: Deque<PendingAcl<ACL_MTU>, MAX_PENDING_ACL>,
}

#[cfg(feature = "raw-acl")]
impl<const ACL_MTU: usize> AclTxState<ACL_MTU> {
    pub(super) const fn new() -> Self {
        Self {
            queue: Deque::new(),
        }
    }

    pub(super) fn clear(&mut self) {
        self.queue.clear();
    }
}

#[cfg(feature = "raw-acl")]
pub(super) struct PendingAcl<const ACL_MTU: usize> {
    handle: ConnHandle,
    pb: PbFlag,
    data: Vec<u8, ACL_MTU>,
    offset: usize,
}
