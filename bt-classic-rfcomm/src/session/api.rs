//! Session construction, configuration, and accessors.

use super::*;

impl<
    const MAX_DLCS: usize,
    const TX_CAPACITY: usize,
    const RX_BACKLOG: usize,
    const MAX_EVENTS: usize,
> RfcommSession<MAX_DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>
{
    /// Creates a session.
    pub fn new(config: RfcommConfig) -> Result<Self, Error> {
        config.validate()?;
        Ok(Self {
            config,
            now: Instant::ZERO,
            handle: None,
            cid: None,
            role: None,
            mux_state: MuxState::Closed,
            mux_disc_waits: false,
            mux_deadline: None,
            mux_retries: 0,
            peer_l2cap_mtu: config.l2cap_params.mtu,
            local_frame_size: config.max_frame_size,
            server_channels: 0,
            flow_off: false,
            dlcs: Vec::new(),
            pending_outbound: Vec::new(),
            tx_cursor: 0,
            rx_backlog: ByteQueue::new(),
            actions: Deque::new(),
            action_data: [0; ACTION_DATA_LEN],
            action_data_len: 0,
            pending_sends: 0,
            credit_frame: [0; CREDIT_FRAME_LEN],
            events: Deque::new(),
            events_dropped: 0,
            rx_dropped: 0,
            protocol_errors: 0,
            rx_scratch: [0; MAX_DATA_EVENT],
        })
    }

    /// Returns the configuration.
    #[must_use]
    pub const fn config(&self) -> RfcommConfig {
        self.config
    }

    /// Registers the RFCOMM PSM with the session's policy.
    ///
    /// The session decides whether an inbound L2CAP channel is wanted, so the
    /// policy leaves acceptance to the session. The local receive MTU and the
    /// requested mode come from [`RfcommConfig::l2cap_params`].
    pub fn register_psms(
        &self,
        stack: &mut impl bt_classic_core::HostOps,
        owner: bt_classic_core::OwnerId,
    ) -> Result<(), bt_core::Error> {
        stack.register_psm_for(
            bt_classic_core::Psm::RFCOMM,
            owner,
            PsmPolicy::from_channel_params(self.config.l2cap_params),
        )
    }

    /// Returns the bound ACL connection handle.
    pub const fn handle(&self) -> Option<ConnHandle> {
        self.handle
    }

    /// Returns the RFCOMM L2CAP channel identifier, once open.
    pub const fn cid(&self) -> Option<ChannelId> {
        self.cid
    }

    /// Returns the local multiplexer role, once it is known.
    pub const fn role(&self) -> Option<RfcommRole> {
        self.role
    }

    /// Returns whether the multiplexer is open.
    #[must_use]
    pub const fn is_connected(&self) -> bool {
        matches!(self.mux_state, MuxState::Open)
    }

    /// Returns whether `server_channel` is listened on.
    #[must_use]
    pub const fn is_listening(&self, server_channel: ServerChannel) -> bool {
        self.server_channels & (1u32 << (server_channel.get() - 1)) != 0
    }

    /// Returns the number of events dropped because the event queue was full.
    #[must_use]
    pub const fn events_dropped(&self) -> u32 {
        self.events_dropped
    }

    /// Returns the number of L2CAP SDUs dropped because the receive backlog was
    /// full.
    #[must_use]
    pub const fn rx_dropped(&self) -> u32 {
        self.rx_dropped
    }

    /// Returns the number of malformed frames or MCC commands observed.
    #[must_use]
    pub const fn protocol_errors(&self) -> u32 {
        self.protocol_errors
    }
}
