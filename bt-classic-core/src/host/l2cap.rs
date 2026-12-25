use super::*;
use crate::Psm;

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
    /// Registers or updates an unowned PSM policy.
    ///
    /// A PSM that another facade already owns, or that the core reserved for an
    /// internal service, is not replaced and reports [`Error::PsmInUse`].
    pub fn register_psm(&mut self, psm: Psm, policy: PsmPolicy) -> Result<(), Error> {
        self.require_ready()?;
        self.l2cap.register_psm(psm.get(), policy)
    }

    /// Registers or updates a PSM policy on behalf of `owner`.
    ///
    /// Re-registering the same PSM for the same owner updates its policy. A PSM
    /// owned by another facade, or reserved by the core, reports
    /// [`Error::PsmInUse`] instead of silently replacing it.
    pub fn register_psm_for(
        &mut self,
        psm: Psm,
        owner: OwnerId,
        policy: PsmPolicy,
    ) -> Result<(), Error> {
        self.require_ready()?;
        self.l2cap.register_psm_for(psm.get(), owner, policy)
    }

    /// Returns the facade that owns `psm`, or `None` when it is not registered.
    #[must_use]
    pub fn psm_owner(&self, psm: Psm) -> Option<OwnerId> {
        self.l2cap.psm_registered_owner(psm.get())
    }

    /// Assigns a registered PSM to a profile facade.
    ///
    /// Channels created for the PSM, inbound or outbound, inherit the owner and
    /// their channel-scoped events are stamped with it. Assigning an owner has
    /// no protocol effect; it only affects event routing. A PSM owned by a
    /// different facade reports [`Error::PsmInUse`].
    pub fn set_psm_owner(&mut self, psm: Psm, owner: OwnerId) -> Result<(), Error> {
        self.require_ready()?;
        self.l2cap.set_psm_owner(psm.get(), owner)
    }

    /// Opens an outbound L2CAP channel to `psm` on an established ACL link.
    ///
    /// Multiple channels may target the same PSM on the same connection; each
    /// one negotiates its own mode and parameters.
    pub fn l2cap_connect(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        psm: Psm,
    ) -> Result<ChannelId, Error> {
        let params = self.l2cap.default_params(psm.get());
        self.l2cap_connect_with_params(now, handle, psm, params)
    }

    /// Opens an outbound L2CAP channel with explicit channel parameters.
    ///
    /// Use this method to request Enhanced Retransmission Mode, a specific MTU,
    /// a flush timeout, or a non-default ERTM parameter set. The PSM policy is
    /// still consulted for security requirements.
    pub fn l2cap_connect_with_params(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        psm: Psm,
        params: L2capChannelParams,
    ) -> Result<ChannelId, Error> {
        self.now = now;
        self.require_ready()?;

        let requirements = self
            .l2cap
            .psm_security(psm.get())
            .unwrap_or(SecurityRequirements::NONE);
        let security = self
            .l2cap
            .connection_security(handle)
            .ok_or(Error::NotFound)?;
        if !requirements.is_satisfied_by(security) {
            let owner = self.l2cap.psm_owner(psm.get());
            let addr = self
                .gap
                .connection(handle)
                .map(|connection| connection.addr)
                .unwrap_or(BdAddr::NULL);
            self.push_event(EventMeta::SecurityRequired {
                handle,
                addr,
                psm: psm.get(),
                requirements,
                owner,
            });
            return Err(Error::InsufficientSecurity);
        }

        self.l2cap.connect_with(handle, psm.get(), params, now)
    }

    /// Accepts an inbound channel request signalled by
    /// [`Event::L2capChannelRequest`].
    pub fn l2cap_accept(&mut self, cid: ChannelId) -> Result<(), Error> {
        self.require_ready()?;
        let effects = self.l2cap.accept(cid, self.now)?;
        self.push_l2cap_effects(effects);
        Ok(())
    }

    /// Accepts an inbound channel request with explicit channel parameters.
    ///
    /// The requested mode must be included in the PSM policy's
    /// [`crate::PsmPolicy::accept_modes`].
    pub fn l2cap_accept_with_params(
        &mut self,
        cid: ChannelId,
        params: L2capChannelParams,
    ) -> Result<(), Error> {
        self.require_ready()?;
        let effects = self.l2cap.accept_with(cid, params, self.now)?;
        self.push_l2cap_effects(effects);
        Ok(())
    }

    /// Rejects an inbound channel request.
    pub fn l2cap_reject(&mut self, cid: ChannelId, result: ConnectionResult) -> Result<(), Error> {
        self.require_ready()?;
        let effects = self.l2cap.reject(cid, result, self.now)?;
        self.push_l2cap_effects(effects);
        Ok(())
    }

    /// Queues an SDU on an open channel.
    ///
    /// Returns [`Error::WouldBlock`] while the previous SDU is still being
    /// segmented (Basic mode) or acknowledged (ERTM).
    /// [`Event::L2capTxReady`] reports that the buffer is free again.
    pub fn l2cap_send(&mut self, cid: ChannelId, data: &[u8]) -> Result<(), Error> {
        self.require_ready()?;
        self.l2cap.send(cid, data)
    }

    /// Closes a channel.
    ///
    /// Channels in `Open` or `Config` send a Disconnection Request and enter
    /// `WaitDisconnect` (the request is deferred while another signaling
    /// transaction is outstanding, and its RTX timer starts only when it is
    /// sent). An inbound channel still in `WaitConnect` is pending with the
    /// peer: it sends the final Connection Response refusal required after a
    /// `Pending` response and removes the channel (Vol 3 Part A §4.3, §6.1.3).
    /// An outbound `WaitConnectRsp` channel is closed locally because the peer
    /// has no established channel yet (§6.1.2).
    pub fn l2cap_disconnect(&mut self, cid: ChannelId) -> Result<(), Error> {
        self.require_ready()?;
        let effects = self.l2cap.disconnect(cid, self.now)?;
        self.push_l2cap_effects(effects);
        Ok(())
    }

    /// Returns a snapshot of a channel, including its negotiated mode and ERTM
    /// parameters.
    pub fn l2cap_channel(&self, cid: ChannelId) -> Option<ChannelInfo> {
        self.l2cap.channel(cid)
    }

    /// Returns the facade that owns `cid`, or `None` when the channel is gone.
    #[must_use]
    pub fn l2cap_owner(&self, cid: ChannelId) -> Option<OwnerId> {
        self.l2cap.channel(cid).map(|info| info.owner)
    }

    /// Assigns an existing channel to a profile facade.
    ///
    /// Action authorization uses this when an owned action creates or claims a
    /// channel. It has no protocol effect.
    pub fn l2cap_set_owner(&mut self, cid: ChannelId, owner: OwnerId) -> Result<(), Error> {
        self.require_ready()?;
        self.l2cap.set_channel_owner(cid, owner)
    }

    /// Iterates over the current L2CAP channels.
    pub fn l2cap_channels(&self) -> impl Iterator<Item = ChannelInfo> + '_ {
        self.l2cap.channels()
    }

    /// Returns the number of malformed or out-of-sequence L2CAP PDUs observed.
    #[must_use]
    pub const fn l2cap_protocol_errors(&self) -> u32 {
        self.l2cap.protocol_errors()
    }

    /// Returns the reliability counters for `cid`, for ERTM or Streaming
    /// channels.
    pub fn l2cap_reliability_counters(&self, cid: ChannelId) -> Option<ReliabilityCounters> {
        self.l2cap.reliability_counters(cid)
    }

    /// Returns ERTM reliability counters accumulated across all channels,
    /// including channels that have been torn down.
    #[must_use]
    pub fn l2cap_reliability_totals(&self) -> ReliabilityCounters {
        self.l2cap.reliability_totals()
    }
}
