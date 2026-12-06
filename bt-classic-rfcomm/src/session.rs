//! The sans-IO RFCOMM multiplexer and data-link connection state machine.
//!
//! One [`RfcommSession`] drives the RFCOMM multiplexer for one ACL connection.
//! The multiplexer runs over a single L2CAP channel on PSM `0x0003`; every data
//! DLC is multiplexed inside that channel with TS 07.10 frames.
//!
//! The application drives the session with core [`Event`] values and applies the
//! returned [`L2capAction`] values to the core `Stack`. Actions must be delivered
//! before polling again, matching the contract used by the other profile crates.

use bt_classic_core::{debug, info, warn};

use bt_classic_core::collections::{Deque, Vec};
use bt_classic_core::{
    ChannelDirection, ChannelId, ConnHandle, ConnectionResult, CoreEventHandler, Duration, Event,
    Instant, L2capAction, L2capChannelParams, L2capEvent, LinkEvent, PsmPolicy, Status,
};

use crate::error::{Error, FrameError};
use crate::frame::{self, Frame, FrameType};
use crate::mcc::{self, Mcc, MccType, Msc, Pn, Rls, Rpn};

/// The L2CAP receive MTU advertised for the RFCOMM channel by default.
pub const DEFAULT_L2CAP_MTU: u16 = 672;

/// The maximum RFCOMM information field emitted by default.
pub const DEFAULT_MAX_FRAME_SIZE: u16 = 127;

/// The initial credit grant advertised by default.
pub const DEFAULT_INITIAL_CREDITS: u8 = 7;

/// A manual PSM policy suitable for RFCOMM.
///
/// Register this for [`frame::PSM`] when the application wants the session to
/// see `L2capChannelRequest` and decide whether an inbound channel is wanted.
pub const DEFAULT_PSM_POLICY: PsmPolicy = PsmPolicy::new(false, DEFAULT_L2CAP_MTU);

/// The largest information field this implementation can encode or decode.
pub const MAX_FRAME_PAYLOAD: usize = 1015;

/// The largest chunk copied into one [`RfcommEvent::Data`] value.
pub const MAX_DATA_EVENT: usize = 128;

const MAX_FRAME_OVERHEAD: usize = 6;
const MAX_FRAME_TOTAL: usize = MAX_FRAME_PAYLOAD + MAX_FRAME_OVERHEAD;
const MAX_ACTIONS: usize = 8;
const ACTION_DATA_LEN: usize = 2048;
const MAX_CONTROL_FRAME: usize = mcc::MAX_VALUE_LEN + MAX_FRAME_OVERHEAD + 2;

/// Session timing and flow-control configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct RfcommConfig {
    /// L2CAP parameters requested for the RFCOMM channel.
    ///
    /// Defaults to Basic mode with [`DEFAULT_L2CAP_MTU`] and accepts either
    /// mode, so a peer that requests Enhanced Retransmission is followed. Set
    /// this to [`L2capChannelParams::enhanced_retransmission`] to ask for ERTM
    /// first. [`L2capChannelParams::mtu`] is the local receive MTU advertised
    /// for PSM `0x0003`.
    pub l2cap_params: L2capChannelParams,
    /// Largest RFCOMM information field this side accepts.
    pub max_frame_size: u16,
    /// Initial credit grant when credit-based flow control is used.
    pub initial_credits: u8,
    /// Time to wait for a PN, SABM, UA, or DISC response.
    pub response_timeout: Duration,
    /// Number of retries before an RFCOMM procedure is abandoned.
    pub max_retries: u8,
    /// Accept inbound DLCs on listened server channels without application
    /// involvement.
    pub auto_accept: bool,
}

impl Default for RfcommConfig {
    fn default() -> Self {
        Self {
            l2cap_params: L2capChannelParams::basic(DEFAULT_L2CAP_MTU),
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            initial_credits: DEFAULT_INITIAL_CREDITS,
            response_timeout: Duration::from_secs(20),
            max_retries: 3,
            auto_accept: false,
        }
    }
}

impl RfcommConfig {
    /// Validates the configuration.
    pub fn validate(self) -> Result<(), Error> {
        let l2cap_mtu = self.l2cap_params.mtu;
        if l2cap_mtu < 48
            || self.max_frame_size == 0
            || usize::from(self.max_frame_size) > MAX_FRAME_PAYLOAD
            || u32::from(self.max_frame_size) + 5 > u32::from(l2cap_mtu)
            || self.initial_credits == 0
            || self.response_timeout == Duration::ZERO
        {
            return Err(Error::InvalidParameter);
        }
        Ok(())
    }
}

/// The local role in the RFCOMM multiplexer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum RfcommRole {
    /// This side opened the multiplexer with SABM on DLCI 0.
    Initiator,
    /// This side answered the multiplexer startup with UA.
    Acceptor,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MuxState {
    Closed,
    WaitL2cap,
    WaitSabm,
    WaitUa,
    Open,
    Closing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DlcState {
    /// An inbound DLC is waiting for [`RfcommSession::accept`] or
    /// [`RfcommSession::reject`].
    Incoming,
    /// A PN command was sent and its response is outstanding.
    WaitPnResponse,
    /// A PN response was sent and SABM is outstanding.
    WaitSabm,
    /// SABM was sent and UA is outstanding.
    WaitUa,
    /// The DLC is open and may carry data.
    Open,
    /// DISC was sent and UA is outstanding.
    Closing,
}

/// An application-visible RFCOMM event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum RfcommEvent<'a> {
    /// The multiplexer is open. `dlci` is `0`.
    Connected {
        /// Connection handle.
        handle: ConnHandle,
        /// Control DLCI (`0`).
        dlci: u8,
    },
    /// An inbound DLC is waiting for [`RfcommSession::accept`] or
    /// [`RfcommSession::reject`].
    Incoming {
        /// Connection handle.
        handle: ConnHandle,
        /// Incoming DLCI.
        dlci: u8,
        /// Server channel carried by the DLCI.
        server_channel: u8,
    },
    /// A DLC is open and may carry data.
    ChannelOpened {
        /// Connection handle.
        handle: ConnHandle,
        /// DLCI.
        dlci: u8,
    },
    /// Data was received on a DLC.
    Data {
        /// Connection handle.
        handle: ConnHandle,
        /// DLCI.
        dlci: u8,
        /// Payload bytes. Large frames are split across several events.
        data: &'a [u8],
    },
    /// A DLC or the multiplexer closed. `dlci == 0` identifies the multiplexer.
    Closed {
        /// Connection handle.
        handle: ConnHandle,
        /// DLCI.
        dlci: u8,
        /// Close reason.
        reason: Status,
    },
    /// The peer granted credits for a DLC.
    Credit {
        /// Connection handle.
        handle: ConnHandle,
        /// DLCI.
        dlci: u8,
        /// Number of credits granted.
        credits: u8,
    },
    /// A recoverable protocol error was observed.
    Error(Error),
}

#[derive(Clone, Copy)]
enum EventMeta {
    Connected {
        handle: ConnHandle,
        dlci: u8,
    },
    Incoming {
        handle: ConnHandle,
        dlci: u8,
        server_channel: u8,
    },
    ChannelOpened {
        handle: ConnHandle,
        dlci: u8,
    },
    Data {
        handle: ConnHandle,
        dlci: u8,
        len: u16,
        data: [u8; MAX_DATA_EVENT],
    },
    Closed {
        handle: ConnHandle,
        dlci: u8,
        reason: Status,
    },
    Credit {
        handle: ConnHandle,
        dlci: u8,
        credits: u8,
    },
    Error(Error),
}

#[derive(Clone, Copy)]
enum ActionMeta {
    Connect {
        handle: ConnHandle,
        psm: u16,
        params: L2capChannelParams,
    },
    Accept {
        cid: ChannelId,
        params: L2capChannelParams,
    },
    Reject {
        cid: ChannelId,
        result: ConnectionResult,
    },
    Send {
        cid: ChannelId,
        offset: usize,
        len: usize,
    },
    Disconnect {
        cid: ChannelId,
    },
}

// Keep the helper available even when this crate's own logging is off: the
// macro is selected by `bt-classic-core`'s features, which another crate in the
// graph may have enabled. Without a backend the macros expand to nothing, so
// the helper is unused either way.
#[cfg_attr(not(any(feature = "log", feature = "defmt")), allow(dead_code))]
fn frame_error_label(error: FrameError) -> &'static str {
    match error {
        FrameError::Incomplete => "incomplete frame",
        FrameError::TooShort => "frame too short",
        FrameError::InvalidAddress => "bad address",
        FrameError::InvalidLength => "bad length",
        FrameError::InvalidControl => "bad control field",
        FrameError::BadFcs => "bad frame check sequence",
        FrameError::InvalidMcc => "malformed mcc",
        FrameError::BufferTooSmall => "frame buffer too small",
        FrameError::InvalidParameter => "bad parameter",
    }
}

struct Dlc<const TX_CAPACITY: usize> {
    dlci: u8,
    state: DlcState,
    peer_mtu: u16,
    credit_based: bool,
    tx_credits: u16,
    rx_credits: u16,
    remote_flow_control: bool,
    remote_signals: u8,
    accepted: bool,
    sabm_received: bool,
    peer_pn: Option<Pn>,
    deadline: Option<Instant>,
    retries: u8,
    tx: Deque<u8, TX_CAPACITY>,
}

impl<const TX_CAPACITY: usize> Dlc<TX_CAPACITY> {
    fn new(dlci: u8, config: RfcommConfig) -> Self {
        Self {
            dlci,
            state: DlcState::Incoming,
            peer_mtu: config.max_frame_size,
            credit_based: false,
            tx_credits: u16::MAX,
            rx_credits: 0,
            remote_flow_control: false,
            remote_signals: mcc::DEFAULT_V24,
            accepted: false,
            sabm_received: false,
            peer_pn: None,
            deadline: None,
            retries: 0,
            tx: Deque::new(),
        }
    }
}

struct ByteQueue<const N: usize> {
    data: [u8; N],
    head: usize,
    len: usize,
}

impl<const N: usize> ByteQueue<N> {
    const fn new() -> Self {
        Self {
            data: [0; N],
            head: 0,
            len: 0,
        }
    }

    const fn len(&self) -> usize {
        self.len
    }

    const fn is_empty(&self) -> bool {
        self.len == 0
    }

    fn clear(&mut self) {
        self.head = 0;
        self.len = 0;
    }

    fn as_slice(&self) -> &[u8] {
        &self.data[self.head..self.head + self.len]
    }

    fn push_slice(&mut self, bytes: &[u8]) -> Result<(), ()> {
        if self.len + bytes.len() > N {
            return Err(());
        }
        if self.head + self.len + bytes.len() > N {
            self.data.copy_within(self.head..self.head + self.len, 0);
            self.head = 0;
        }
        let end = self.head + self.len;
        self.data[end..end + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
        Ok(())
    }

    fn copy_prefix(&self, out: &mut [u8]) {
        out.copy_from_slice(&self.as_slice()[..out.len()]);
    }

    fn remove_prefix(&mut self, count: usize) {
        if count >= self.len {
            self.clear();
        } else {
            self.head += count;
            self.len -= count;
        }
    }
}

/// A sans-IO RFCOMM multiplexer for one ACL connection.
///
/// `MAX_DLCS` bounds the number of concurrent data channels, `TX_CAPACITY`
/// bounds the bytes queued per DLC, `RX_BACKLOG` bounds the bytes waiting to be
/// parsed from L2CAP, and `MAX_EVENTS` bounds the application event queue.
pub struct RfcommSession<
    const MAX_DLCS: usize = 8,
    const TX_CAPACITY: usize = 1024,
    const RX_BACKLOG: usize = 1024,
    const MAX_EVENTS: usize = 16,
> {
    config: RfcommConfig,
    now: Instant,
    handle: Option<ConnHandle>,
    cid: Option<ChannelId>,
    role: Option<RfcommRole>,
    mux_state: MuxState,
    mux_deadline: Option<Instant>,
    mux_retries: u8,
    peer_l2cap_mtu: u16,
    local_frame_size: u16,
    server_channels: u32,
    flow_off: bool,
    dlcs: Vec<Dlc<TX_CAPACITY>, MAX_DLCS>,
    pending_outbound: Vec<u8, MAX_DLCS>,
    tx_cursor: usize,
    rx_backlog: ByteQueue<RX_BACKLOG>,
    actions: Deque<ActionMeta, MAX_ACTIONS>,
    action_data: [u8; ACTION_DATA_LEN],
    action_data_len: usize,
    pending_sends: usize,
    events: Deque<EventMeta, MAX_EVENTS>,
    events_dropped: u32,
    rx_dropped: u32,
    protocol_errors: u32,
    rx_scratch: [u8; MAX_DATA_EVENT],
}

/// The default RFCOMM session capacities.
pub type DefaultRfcommSession = RfcommSession<8, 1024, 1024, 16>;

impl<
    const MAX_DLCS: usize,
    const TX_CAPACITY: usize,
    const RX_BACKLOG: usize,
    const MAX_EVENTS: usize,
> bt_classic_core::ActionSource for RfcommSession<MAX_DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>
{
    type Action<'a>
        = L2capAction<'a>
    where
        Self: 'a;

    fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        RfcommSession::poll_action(self)
    }
}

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
        stack: &mut impl bt_classic_core::StackOps,
    ) -> Result<(), bt_classic_core::Error> {
        stack.register_psm(
            frame::PSM,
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
    pub const fn is_listening(&self, server_channel: u8) -> bool {
        if !frame::is_server_channel(server_channel) {
            return false;
        }
        self.server_channels & (1u32 << (server_channel - 1)) != 0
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

    /// Registers a server channel for inbound DLCs.
    ///
    /// `handle` binds the session to an ACL connection. A session may listen on
    /// several server channels, but only one ACL connection at a time.
    pub fn listen(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        server_channel: u8,
    ) -> Result<(), Error> {
        self.now = now;
        self.bind_handle(handle)?;
        if !frame::is_server_channel(server_channel) {
            return Err(Error::InvalidParameter);
        }
        if matches!(self.role, Some(RfcommRole::Initiator))
            && !matches!(self.mux_state, MuxState::Closed)
        {
            return Err(Error::UnexpectedState);
        }
        self.server_channels |= 1u32 << (server_channel - 1);
        Ok(())
    }

    /// Stops listening on a server channel.
    pub fn unlisten(&mut self, server_channel: u8) -> Result<(), Error> {
        if !frame::is_server_channel(server_channel) {
            return Err(Error::InvalidParameter);
        }
        let mask = 1u32 << (server_channel - 1);
        if self.server_channels & mask == 0 {
            return Err(Error::NotFound);
        }
        self.server_channels &= !mask;
        Ok(())
    }

    /// Opens `server_channel` as an outbound DLC.
    ///
    /// If the multiplexer is not open yet, the session opens L2CAP to PSM
    /// `0x0003`, starts the multiplexer, and then opens the DLC. Several DLCs
    /// may be queued before the multiplexer becomes ready.
    pub fn connect(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        server_channel: u8,
    ) -> Result<(), Error> {
        self.now = now;
        self.bind_handle(handle)?;
        if !frame::is_server_channel(server_channel) {
            return Err(Error::InvalidParameter);
        }
        if matches!(self.role, Some(RfcommRole::Acceptor))
            && !matches!(self.mux_state, MuxState::Closed)
        {
            return Err(Error::UnexpectedState);
        }
        self.role = Some(RfcommRole::Initiator);
        match self.mux_state {
            MuxState::Open => self.start_dlc(server_channel),
            MuxState::Closed => {
                if self.pending_outbound.contains(&server_channel) {
                    return Err(Error::UnexpectedState);
                }
                self.pending_outbound
                    .push(server_channel)
                    .map_err(|_| Error::NoResources)?;
                self.mux_state = MuxState::WaitL2cap;
                self.queue_connect()
            }
            MuxState::WaitL2cap => {
                if self.pending_outbound.contains(&server_channel) {
                    return Err(Error::UnexpectedState);
                }
                self.pending_outbound
                    .push(server_channel)
                    .map_err(|_| Error::NoResources)?;
                Ok(())
            }
            MuxState::Closing => Err(Error::UnexpectedState),
            MuxState::WaitSabm | MuxState::WaitUa => {
                if self.pending_outbound.contains(&server_channel) {
                    return Err(Error::UnexpectedState);
                }
                self.pending_outbound
                    .push(server_channel)
                    .map_err(|_| Error::NoResources)?;
                Ok(())
            }
        }
    }

    /// Accepts a DLC that was reported with [`RfcommEvent::Incoming`].
    pub fn accept(&mut self, now: Instant, dlci: u8) -> Result<(), Error> {
        self.now = now;
        let index = self.dlc_index(dlci).ok_or(Error::NotFound)?;
        if self.dlcs[index].state == DlcState::Incoming {
            self.accept_dlc(index)?;
        }
        Ok(())
    }

    /// Rejects a DLC that was reported with [`RfcommEvent::Incoming`].
    pub fn reject(&mut self, now: Instant, dlci: u8) -> Result<(), Error> {
        self.now = now;
        let index = self.dlc_index(dlci).ok_or(Error::NotFound)?;
        if !matches!(
            self.dlcs[index].state,
            DlcState::Incoming | DlcState::WaitSabm
        ) {
            return Err(Error::UnexpectedState);
        }
        let handle = self.handle;
        let dlci = self.dlcs[index].dlci;
        warn!(
            "rfcomm",
            "dlc rejected",
            u8("dlci", dlci),
            text("rejected by application")
        );
        self.send_control(dlci, FrameType::Dm, true, self.response_bit())?;
        let _ = self.dlcs.remove(index);
        if let Some(handle) = handle {
            self.emit(EventMeta::Closed {
                handle,
                dlci,
                reason: Status::CONNECTION_REJECTED_LIMITED_RESOURCES,
            });
        }
        Ok(())
    }

    /// Queues data for an open DLC.
    ///
    /// The whole slice is accepted or none of it is. Data larger than the
    /// negotiated frame size is fragmented across frames, subject to credit
    /// flow control. Returns [`Error::WouldBlock`] when the per-DLC TX buffer
    /// cannot hold the slice right now, and [`Error::NoResources`] when the
    /// slice can never fit in the configured capacity.
    pub fn send(&mut self, dlci: u8, data: &[u8]) -> Result<(), Error> {
        let index = self.dlc_index(dlci).ok_or(Error::NotFound)?;
        if self.dlcs[index].state != DlcState::Open {
            return Err(Error::UnexpectedState);
        }
        if data.is_empty() {
            return Ok(());
        }
        if data.len() > TX_CAPACITY {
            return Err(Error::NoResources);
        }
        if self.dlcs[index].tx.len() + data.len() > TX_CAPACITY {
            return Err(Error::WouldBlock);
        }
        for &byte in data {
            self.dlcs[index]
                .tx
                .push_back(byte)
                .map_err(|_| Error::NoResources)?;
        }
        self.pump_tx();
        let dlc = &self.dlcs[index];
        if !dlc.tx.is_empty() {
            if self.flow_off {
                debug!(
                    "rfcomm",
                    "transmit waiting",
                    u8("dlci", dlc.dlci),
                    text("aggregate flow control off")
                );
            } else if dlc.credit_based && dlc.tx_credits == 0 {
                debug!(
                    "rfcomm",
                    "transmit waiting",
                    u8("dlci", dlc.dlci),
                    text("no transmit credits")
                );
            } else if dlc.remote_flow_control {
                debug!(
                    "rfcomm",
                    "transmit waiting",
                    u8("dlci", dlc.dlci),
                    text("peer flow control off")
                );
            }
        }
        Ok(())
    }

    /// Returns whether a DLC has no information bytes waiting for a frame.
    ///
    /// Profile engines use this to avoid appending a new AT line to a frame
    /// that is still waiting for RFCOMM credits; some peers (Zephyr's HFP
    /// implementation, for example) parse only one AT line per RFCOMM frame.
    #[must_use]
    pub fn tx_is_empty(&self, dlci: u8) -> bool {
        match self.dlc_index(dlci) {
            Some(index) => self.dlcs[index].tx.is_empty(),
            None => true,
        }
    }

    /// Returns the number of bytes that can still be queued for a DLC.
    ///
    /// The result is zero when the DLC does not exist or its per-DLC transmit
    /// buffer is full.
    #[must_use]
    pub fn tx_free(&self, dlci: u8) -> usize {
        match self.dlc_index(dlci) {
            Some(index) => TX_CAPACITY.saturating_sub(self.dlcs[index].tx.len()),
            None => 0,
        }
    }

    /// Closes a DLC.
    ///
    /// The session uses the most recent `now` supplied by another call.
    pub fn close(&mut self, dlci: u8) -> Result<(), Error> {
        let index = self.dlc_index(dlci).ok_or(Error::NotFound)?;
        match self.dlcs[index].state {
            DlcState::Incoming => {
                self.reject(self.now, dlci)?;
            }
            DlcState::WaitPnResponse | DlcState::WaitSabm | DlcState::WaitUa => {
                let handle = self.handle;
                let dlci = self.dlcs[index].dlci;
                self.send_control(dlci, FrameType::Disc, true, self.command_bit())?;
                let _ = self.dlcs.remove(index);
                if let Some(handle) = handle {
                    self.emit(EventMeta::Closed {
                        handle,
                        dlci,
                        reason: Status::CONNECTION_TERMINATED_BY_LOCAL_HOST,
                    });
                }
            }
            DlcState::Open => {
                self.dlcs[index].state = DlcState::Closing;
                self.dlcs[index].tx.clear();
                self.dlcs[index].retries = 0;
                self.dlcs[index].deadline =
                    Some(self.now.wrapping_add(self.config.response_timeout));
                let dlci = self.dlcs[index].dlci;
                self.send_control(dlci, FrameType::Disc, true, self.command_bit())?;
            }
            DlcState::Closing => {}
        }
        Ok(())
    }

    /// Closes a DLC at `now`.
    ///
    /// This is the time-aware form of [`Self::close`]. The session uses the
    /// supplied time for the disconnect response deadline.
    pub fn close_at(&mut self, now: Instant, dlci: u8) -> Result<(), Error> {
        self.now = now;
        self.close(dlci)
    }

    /// Closes the multiplexer and releases the L2CAP channel.
    pub fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        let Some(cid) = self.cid else {
            return Err(Error::UnexpectedState);
        };
        match self.mux_state {
            MuxState::Open => {
                self.send_control(0, FrameType::Disc, true, self.command_bit())?;
                self.mux_state = MuxState::Closing;
                self.mux_deadline = Some(now.wrapping_add(self.config.response_timeout));
                self.mux_retries = 0;
                let reason = Status::CONNECTION_TERMINATED_BY_LOCAL_HOST;
                self.close_all(reason);
                Ok(())
            }
            MuxState::Closed => {
                self.reset_link(false);
                self.queue_disconnect(cid)
            }
            _ => {
                self.close_all(Status::CONNECTION_TERMINATED_BY_LOCAL_HOST);
                self.reset_link(false);
                self.queue_disconnect(cid)
            }
        }
    }

    /// Returns the next profile deadline.
    pub fn next_deadline(&self) -> Option<Instant> {
        let mut deadline = self.mux_deadline;
        for dlc in &self.dlcs {
            if let Some(candidate) = dlc.deadline {
                deadline = Some(match deadline {
                    Some(current) if Instant::reached(candidate, current) => current,
                    _ => candidate,
                });
            }
        }
        deadline
    }

    /// Expires timers and retries outstanding procedures.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.now = now;

        if let Some(deadline) = self.mux_deadline
            && Instant::reached(now, deadline)
        {
            self.mux_deadline = None;
            match self.mux_state {
                MuxState::WaitUa => {
                    warn!(
                        "rfcomm",
                        "multiplexer procedure timed out",
                        text("sabm"),
                        dec("retry", u32::from(self.mux_retries))
                    );
                    if self.mux_retries < self.config.max_retries {
                        self.mux_retries = self.mux_retries.saturating_add(1);
                        if self
                            .send_control(0, FrameType::Sabm, true, self.command_bit())
                            .is_ok()
                        {
                            self.mux_deadline =
                                Some(now.wrapping_add(self.config.response_timeout));
                        }
                    } else {
                        self.abort_mux(Status::CONNECTION_TIMEOUT);
                    }
                }
                MuxState::Closing => {
                    warn!(
                        "rfcomm",
                        "multiplexer procedure timed out",
                        text("disc"),
                        dec("retry", u32::from(self.mux_retries))
                    );
                    if self.mux_retries < self.config.max_retries {
                        self.mux_retries = self.mux_retries.saturating_add(1);
                        if self
                            .send_control(0, FrameType::Disc, true, self.command_bit())
                            .is_ok()
                        {
                            self.mux_deadline =
                                Some(now.wrapping_add(self.config.response_timeout));
                        }
                    } else {
                        self.abort_mux(Status::CONNECTION_TIMEOUT);
                    }
                }
                _ => {}
            }
        }

        let mut index = self.dlcs.len();
        while index > 0 {
            index -= 1;
            let Some(deadline) = self.dlcs[index].deadline else {
                continue;
            };
            if !Instant::reached(now, deadline) {
                continue;
            }
            warn!("rfcomm", "dlc procedure timed out", |line| {
                line.u8("dlci", self.dlcs[index].dlci);
                line.text(match self.dlcs[index].state {
                    DlcState::WaitPnResponse => "pn",
                    DlcState::WaitSabm => "pn response",
                    DlcState::WaitUa => "sabm",
                    DlcState::Closing => "disc",
                    DlcState::Incoming | DlcState::Open => "idle",
                });
                line.dec("retry", u32::from(self.dlcs[index].retries));
            });
            match self.dlcs[index].state {
                DlcState::WaitPnResponse => {
                    if self.dlcs[index].retries < self.config.max_retries {
                        self.dlcs[index].retries = self.dlcs[index].retries.saturating_add(1);
                        self.dlcs[index].deadline =
                            Some(now.wrapping_add(self.config.response_timeout));
                        let _ = self.send_pn_command(index);
                    } else {
                        self.abort_dlc(index, Status::CONNECTION_TIMEOUT);
                    }
                }
                DlcState::WaitSabm => {
                    if self.dlcs[index].retries < self.config.max_retries {
                        self.dlcs[index].retries = self.dlcs[index].retries.saturating_add(1);
                        self.dlcs[index].deadline =
                            Some(now.wrapping_add(self.config.response_timeout));
                        let _ = self.send_pn_response(index);
                    } else {
                        self.abort_dlc(index, Status::CONNECTION_TIMEOUT);
                    }
                }
                DlcState::WaitUa => {
                    if self.dlcs[index].retries < self.config.max_retries {
                        self.dlcs[index].retries = self.dlcs[index].retries.saturating_add(1);
                        self.dlcs[index].deadline =
                            Some(now.wrapping_add(self.config.response_timeout));
                        let _ = self.send_sabm(index);
                    } else {
                        self.abort_dlc(index, Status::CONNECTION_TIMEOUT);
                    }
                }
                DlcState::Closing => {
                    if self.dlcs[index].retries < self.config.max_retries {
                        self.dlcs[index].retries = self.dlcs[index].retries.saturating_add(1);
                        self.dlcs[index].deadline =
                            Some(now.wrapping_add(self.config.response_timeout));
                        let dlci = self.dlcs[index].dlci;
                        let _ = self.send_control(dlci, FrameType::Disc, true, self.command_bit());
                    } else {
                        self.finish_close(index, Status::CONNECTION_TIMEOUT);
                    }
                }
                DlcState::Incoming | DlcState::Open => {
                    self.dlcs[index].deadline = None;
                }
            }
        }

        self.start_pending_outbound();
        self.pump_tx();
        self.pump_rx();
    }

    /// Returns the next queued action.
    pub fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        let action = self.actions.pop_front()?;
        if matches!(action, ActionMeta::Send { .. }) {
            self.pending_sends = self.pending_sends.saturating_sub(1);
        }
        Some(match action {
            ActionMeta::Connect {
                handle,
                psm,
                params,
            } => L2capAction::Connect {
                handle,
                psm,
                params,
            },
            ActionMeta::Accept { cid, params } => L2capAction::Accept { cid, params },
            ActionMeta::Reject { cid, result } => L2capAction::Reject { cid, result },
            ActionMeta::Send { cid, offset, len } => L2capAction::Send {
                cid,
                data: &self.action_data[offset..offset + len],
            },
            ActionMeta::Disconnect { cid } => L2capAction::Disconnect { cid },
        })
    }

    /// Returns whether an action is queued.
    #[must_use]
    pub fn has_action(&self) -> bool {
        !self.actions.is_empty()
    }

    /// Returns the next application event.
    pub fn poll_event(&mut self) -> Option<RfcommEvent<'_>> {
        self.pump_rx();
        let event = self.events.pop_front()?;
        Some(match event {
            EventMeta::Connected { handle, dlci } => RfcommEvent::Connected { handle, dlci },
            EventMeta::Incoming {
                handle,
                dlci,
                server_channel,
            } => RfcommEvent::Incoming {
                handle,
                dlci,
                server_channel,
            },
            EventMeta::ChannelOpened { handle, dlci } => {
                RfcommEvent::ChannelOpened { handle, dlci }
            }
            EventMeta::Data {
                handle,
                dlci,
                len,
                data,
            } => {
                let len = usize::from(len);
                self.rx_scratch[..len].copy_from_slice(&data[..len]);
                RfcommEvent::Data {
                    handle,
                    dlci,
                    data: &self.rx_scratch[..len],
                }
            }
            EventMeta::Closed {
                handle,
                dlci,
                reason,
            } => RfcommEvent::Closed {
                handle,
                dlci,
                reason,
            },
            EventMeta::Credit {
                handle,
                dlci,
                credits,
            } => RfcommEvent::Credit {
                handle,
                dlci,
                credits,
            },
            EventMeta::Error(error) => RfcommEvent::Error(error),
        })
    }

    /// Consumes one core event.
    pub fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error> {
        self.now = now;
        if let Some(link) = event.link() {
            return match link {
                LinkEvent::Connected { handle, .. } => {
                    if self.handle.is_none() {
                        self.handle = Some(handle);
                    }
                    Ok(())
                }
                LinkEvent::Disconnected { handle, reason } => {
                    if self.handle.is_some() && self.handle != Some(handle) {
                        return Ok(());
                    }
                    self.close_all(reason);
                    self.reset_link(true);
                    Ok(())
                }
                LinkEvent::SecurityState { .. } | LinkEvent::SecurityRequired { .. } => Ok(()),
            };
        }
        let Some(l2cap) = event.l2cap() else {
            return Ok(());
        };
        match l2cap {
            L2capEvent::Request { handle, cid, psm } => self.on_l2cap_request(handle, cid, psm),
            L2capEvent::Opened {
                handle,
                cid,
                psm,
                mtu,
                direction,
            } => self.on_l2cap_opened(handle, cid, psm, mtu, direction),
            L2capEvent::Data { handle, cid, data } => self.on_l2cap_data(handle, cid, data),
            L2capEvent::Closed {
                handle,
                cid,
                reason,
            } => {
                if self.handle.is_some() && self.handle != Some(handle) {
                    return Ok(());
                }
                if self.cid != Some(cid) {
                    return Ok(());
                }
                self.close_all(reason);
                self.reset_link(false);
                Ok(())
            }
            L2capEvent::TxReady { cid } => {
                if self.cid == Some(cid) {
                    self.start_pending_outbound();
                    self.pump_tx();
                }
                Ok(())
            }
        }
    }

    fn bind_handle(&mut self, handle: ConnHandle) -> Result<(), Error> {
        match self.handle {
            Some(current) if current != handle => Err(Error::UnexpectedState),
            Some(_) => Ok(()),
            None => {
                self.handle = Some(handle);
                Ok(())
            }
        }
    }

    fn on_l2cap_request(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
    ) -> Result<(), Error> {
        if psm != frame::PSM {
            return Ok(());
        }
        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        if self.handle.is_none() {
            self.handle = Some(handle);
        }
        if self.server_channels == 0 {
            warn!(
                "rfcomm",
                "channel rejected",
                text("no server channel is listened on")
            );
            self.queue_reject(cid, ConnectionResult::PsmNotSupported)?;
            return Ok(());
        }
        if self.cid.is_some() || !matches!(self.mux_state, MuxState::Closed) {
            warn!(
                "rfcomm",
                "channel rejected",
                text("multiplexer already active")
            );
            self.queue_reject(cid, ConnectionResult::NoResourcesAvailable)?;
            return Ok(());
        }
        self.cid = Some(cid);
        self.role = Some(RfcommRole::Acceptor);
        self.mux_state = MuxState::WaitSabm;
        self.mux_deadline = None;
        self.peer_l2cap_mtu = self.config.l2cap_params.mtu;
        self.local_frame_size = self.config.max_frame_size;
        self.queue_accept(cid)
    }

    fn on_l2cap_opened(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        mtu: u16,
        direction: ChannelDirection,
    ) -> Result<(), Error> {
        if psm != frame::PSM {
            return Ok(());
        }
        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        match self.cid {
            Some(current) if current == cid => {}
            None if matches!(direction, ChannelDirection::Inbound)
                && self.server_channels != 0
                && matches!(self.mux_state, MuxState::Closed) =>
            {
                self.handle = Some(handle);
                self.cid = Some(cid);
                self.role = Some(RfcommRole::Acceptor);
                self.mux_state = MuxState::WaitSabm;
            }
            None if matches!(direction, ChannelDirection::Outbound)
                && matches!(self.mux_state, MuxState::WaitL2cap) =>
            {
                self.handle = Some(handle);
                self.cid = Some(cid);
                self.role = Some(RfcommRole::Initiator);
            }
            _ => return Ok(()),
        }

        self.peer_l2cap_mtu = mtu.max(5);
        self.local_frame_size = self.config.max_frame_size.min(mtu.saturating_sub(5)).max(1);

        match direction {
            ChannelDirection::Outbound => {
                self.role = Some(RfcommRole::Initiator);
                self.mux_state = MuxState::WaitUa;
                self.mux_retries = 0;
                self.send_control(0, FrameType::Sabm, true, self.command_bit())?;
                self.mux_deadline = Some(self.now.wrapping_add(self.config.response_timeout));
            }
            ChannelDirection::Inbound => {
                self.role = Some(RfcommRole::Acceptor);
                self.mux_state = MuxState::WaitSabm;
                self.mux_deadline = None;
            }
        }
        debug!("rfcomm", "multiplexer starting", |line| {
            line.text(if matches!(direction, ChannelDirection::Outbound) {
                "sabm sent"
            } else {
                "waiting for peer sabm"
            });
        });
        Ok(())
    }

    fn on_l2cap_data(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        data: &[u8],
    ) -> Result<(), Error> {
        if self.handle.is_some() && self.handle != Some(handle) {
            return Ok(());
        }
        if self.cid != Some(cid) {
            return Ok(());
        }
        self.pump_rx();
        if self.rx_backlog.push_slice(data).is_err() {
            self.rx_dropped = self.rx_dropped.saturating_add(1);
            warn!(
                "rfcomm",
                "receive backlog full",
                text("sdu dropped"),
                dec("dropped", self.rx_dropped)
            );
            self.emit(EventMeta::Error(Error::NoResources));
            return Err(Error::NoResources);
        }
        self.pump_rx();
        Ok(())
    }

    fn on_mux_open(&mut self) -> Result<(), Error> {
        self.mux_state = MuxState::Open;
        self.mux_deadline = None;
        self.mux_retries = 0;
        if let Some(handle) = self.handle {
            info!("rfcomm", "multiplexer open", u16("handle", handle.raw()));
            self.emit(EventMeta::Connected { handle, dlci: 0 });
        }
        self.start_pending_outbound();
        self.pump_tx();
        Ok(())
    }

    fn start_pending_outbound(&mut self) {
        if !matches!(self.mux_state, MuxState::Open) {
            return;
        }
        while let Some(server_channel) = self.pending_outbound.pop() {
            if self.actions.is_full() || self.action_data_len + MAX_CONTROL_FRAME > ACTION_DATA_LEN
            {
                debug!(
                    "rfcomm",
                    "dlc start deferred",
                    u8("server_channel", server_channel),
                    text("action queue full")
                );
                let _ = self.pending_outbound.push(server_channel);
                return;
            }
            if let Err(error) = self.start_dlc(server_channel) {
                self.emit(EventMeta::Error(error));
            }
        }
    }

    fn start_dlc(&mut self, server_channel: u8) -> Result<(), Error> {
        if !frame::is_server_channel(server_channel) {
            return Err(Error::InvalidParameter);
        }
        let dlci = frame::dlci_for(server_channel, true);
        if self.dlc_index(dlci).is_some() {
            return Err(Error::UnexpectedState);
        }
        if self.dlcs.len() >= MAX_DLCS {
            warn!(
                "rfcomm",
                "dlc rejected",
                u8("server_channel", server_channel),
                text("no free dlc slot")
            );
            return Err(Error::NoResources);
        }
        let mut dlc = Dlc::new(dlci, self.config);
        dlc.state = DlcState::WaitPnResponse;
        dlc.credit_based = true;
        dlc.tx_credits = 0;
        dlc.peer_mtu = self.local_frame_size;
        dlc.rx_credits = u16::from(self.config.initial_credits);
        dlc.deadline = Some(self.now.wrapping_add(self.config.response_timeout));
        self.dlcs.push(dlc).map_err(|_| Error::NoResources)?;
        let index = self.dlcs.len() - 1;
        debug!(
            "rfcomm",
            "dlc started",
            u8("server_channel", server_channel),
            u8("dlci", dlci),
            text("pn sent")
        );
        if let Err(error) = self.send_pn_command(index) {
            let _ = self.dlcs.remove(index);
            return Err(error);
        }
        Ok(())
    }

    fn send_pn_command(&mut self, index: usize) -> Result<(), Error> {
        let dlci = self.dlcs[index].dlci;
        let pn = Pn {
            dlci,
            flow_control: mcc::PN_FLOW_CONTROL_COMMAND,
            priority: 0,
            ack_timer: 0,
            max_frame_size: self.local_frame_size,
            max_retransmissions: 0,
            credits: self.config.initial_credits,
        };
        let mut value = [0u8; Pn::LEN];
        pn.encode(&mut value);
        self.send_mcc(MccType::Pn, true, &value)
    }

    fn send_pn_response(&mut self, index: usize) -> Result<(), Error> {
        let dlc = &self.dlcs[index];
        // A peer that opened the DLC without sending a PN command did not tell
        // us whether it supports credit-based flow control. Answer without
        // credits instead of claiming a mode the peer never asked for; a PN
        // response that arrives later upgrades the DLC through `apply_pn`.
        let credit_based = dlc.peer_pn.map(Pn::credit_based).unwrap_or(false);
        debug!("rfcomm", "pn negotiated", |line| {
            line.u8("dlci", dlc.dlci);
            line.bool("credit_based", credit_based);
            if credit_based {
                line.dec("credits", u32::from(dlc.rx_credits.min(255)));
            } else {
                line.text("peer sent no pn; no credit mode");
            }
        });
        let pn = Pn {
            dlci: dlc.dlci,
            flow_control: if credit_based {
                mcc::PN_FLOW_CONTROL_RESPONSE
            } else {
                0
            },
            priority: dlc.peer_pn.map(|pn| pn.priority).unwrap_or(0),
            ack_timer: dlc.peer_pn.map(|pn| pn.ack_timer).unwrap_or(0),
            max_frame_size: dlc.peer_mtu,
            max_retransmissions: 0,
            credits: if credit_based {
                dlc.rx_credits.min(255) as u8
            } else {
                0
            },
        };
        let mut value = [0u8; Pn::LEN];
        pn.encode(&mut value);
        self.send_mcc(MccType::Pn, false, &value)
    }

    fn send_sabm(&mut self, index: usize) -> Result<(), Error> {
        let dlci = self.dlcs[index].dlci;
        self.send_control(dlci, FrameType::Sabm, true, self.command_bit())?;
        self.dlcs[index].state = DlcState::WaitUa;
        self.dlcs[index].deadline = Some(self.now.wrapping_add(self.config.response_timeout));
        Ok(())
    }

    fn send_ua(&mut self, index: usize) -> Result<(), Error> {
        let dlci = self.dlcs[index].dlci;
        self.send_control(dlci, FrameType::Ua, true, self.response_bit())
    }

    fn accept_dlc(&mut self, index: usize) -> Result<(), Error> {
        if self.dlcs[index].state != DlcState::Incoming {
            return Ok(());
        }
        debug!(
            "rfcomm",
            "dlc accepted",
            u8("dlci", self.dlcs[index].dlci),
            bool("pn_received", self.dlcs[index].peer_pn.is_some())
        );
        self.dlcs[index].accepted = true;
        if let Some(pn) = self.dlcs[index].peer_pn {
            self.apply_pn(index, pn);
            self.dlcs[index].rx_credits = if self.dlcs[index].credit_based {
                u16::from(self.config.initial_credits)
            } else {
                0
            };
            self.send_pn_response(index)?;
        }
        if self.dlcs[index].sabm_received {
            self.send_ua(index)?;
            self.open_dlc(index)?;
        } else {
            self.dlcs[index].state = DlcState::WaitSabm;
            self.dlcs[index].deadline = Some(self.now.wrapping_add(self.config.response_timeout));
            self.dlcs[index].retries = 0;
        }
        Ok(())
    }

    fn open_dlc(&mut self, index: usize) -> Result<(), Error> {
        self.dlcs[index].state = DlcState::Open;
        self.dlcs[index].deadline = None;
        self.dlcs[index].retries = 0;
        let dlci = self.dlcs[index].dlci;
        info!(
            "rfcomm",
            "dlc opened",
            u8("dlci", dlci),
            u8("server_channel", frame::server_channel(dlci)),
            bool("credit_based", self.dlcs[index].credit_based)
        );
        let mut value = [0u8; Msc::LEN];
        Msc {
            dlci,
            signals: mcc::DEFAULT_V24,
        }
        .encode(&mut value);
        self.send_mcc(MccType::Msc, true, &value)?;
        if let Some(handle) = self.handle {
            self.emit(EventMeta::ChannelOpened { handle, dlci });
        }
        self.pump_tx();
        Ok(())
    }

    fn apply_pn(&mut self, index: usize, pn: Pn) {
        let local = self.local_frame_size;
        let peer_mtu = if pn.max_frame_size == 0 {
            local
        } else {
            pn.max_frame_size.min(local).max(1)
        };
        let credit_based = pn.credit_based();
        {
            let dlc = &mut self.dlcs[index];
            dlc.peer_mtu = peer_mtu;
            dlc.credit_based = credit_based;
            dlc.tx_credits = if credit_based {
                u16::from(pn.credits)
            } else {
                u16::MAX
            };
            dlc.remote_flow_control = false;
        }
        if credit_based
            && pn.credits > 0
            && let Some(handle) = self.handle
        {
            let dlci = self.dlcs[index].dlci;
            self.emit(EventMeta::Credit {
                handle,
                dlci,
                credits: pn.credits,
            });
        }
        self.pump_tx();
    }

    fn on_sabm(&mut self, frame: Frame<'_>) -> Result<(), Error> {
        if frame.dlci == frame::CONTROL_DLCI {
            match self.mux_state {
                MuxState::Closed | MuxState::WaitL2cap => {
                    warn!(
                        "rfcomm",
                        "multiplexer sabm rejected",
                        text("multiplexer not started")
                    );
                    self.send_control(0, FrameType::Dm, true, self.response_bit())?;
                }
                MuxState::WaitSabm | MuxState::WaitUa | MuxState::Open => {
                    self.send_control(0, FrameType::Ua, true, self.response_bit())?;
                    if !matches!(self.mux_state, MuxState::Open) {
                        self.on_mux_open()?;
                    }
                }
                MuxState::Closing => {
                    warn!(
                        "rfcomm",
                        "multiplexer sabm rejected",
                        text("multiplexer closing")
                    );
                    self.send_control(0, FrameType::Dm, true, self.response_bit())?;
                }
            }
            return Ok(());
        }

        let server_channel = frame::server_channel(frame.dlci);
        let Some(index) = self.dlc_index(frame.dlci) else {
            if !frame::is_server_channel(server_channel) || !self.is_listening(server_channel) {
                warn!(
                    "rfcomm",
                    "dlc rejected",
                    u8("dlci", frame.dlci),
                    u8("server_channel", server_channel),
                    text("server channel not listened on")
                );
                self.send_control(frame.dlci, FrameType::Dm, true, self.response_bit())?;
                return Ok(());
            }
            if self.dlcs.len() >= MAX_DLCS {
                warn!(
                    "rfcomm",
                    "dlc rejected",
                    u8("dlci", frame.dlci),
                    text("no free dlc slot")
                );
                self.send_control(frame.dlci, FrameType::Dm, true, self.response_bit())?;
                return Ok(());
            }
            let mut dlc = Dlc::new(frame.dlci, self.config);
            dlc.sabm_received = true;
            dlc.accepted = self.config.auto_accept;
            self.dlcs.push(dlc).map_err(|_| Error::NoResources)?;
            let index = self.dlcs.len() - 1;
            if self.config.auto_accept {
                self.accept_dlc(index)?;
            } else if let Some(handle) = self.handle {
                self.emit(EventMeta::Incoming {
                    handle,
                    dlci: frame.dlci,
                    server_channel,
                });
            }
            return Ok(());
        };

        self.dlcs[index].sabm_received = true;
        match self.dlcs[index].state {
            DlcState::Incoming => {
                if self.dlcs[index].accepted {
                    self.send_ua(index)?;
                    self.open_dlc(index)?;
                }
            }
            DlcState::WaitPnResponse => {
                // The peer opened the DLC without waiting for our PN response.
                // Reply before accepting so the peer learns our parameters.
                // Without a PN answer there are no transmit credits, so treat
                // the DLC as not using credit-based flow control until a late
                // PN response arrives; otherwise every send would stall.
                debug!(
                    "rfcomm",
                    "sabm before pn response",
                    u8("dlci", frame.dlci),
                    text("credit flow control disabled")
                );
                self.dlcs[index].credit_based = false;
                self.dlcs[index].tx_credits = u16::MAX;
                self.dlcs[index].rx_credits = 0;
                self.send_pn_response(index)?;
                self.send_ua(index)?;
                self.open_dlc(index)?;
            }
            DlcState::WaitSabm | DlcState::WaitUa => {
                self.send_ua(index)?;
                self.open_dlc(index)?;
            }
            DlcState::Open => {
                self.send_ua(index)?;
            }
            DlcState::Closing => {
                warn!(
                    "rfcomm",
                    "sabm during close",
                    u8("dlci", frame.dlci),
                    text("answering with dm")
                );
                self.send_control(frame.dlci, FrameType::Dm, true, self.response_bit())?;
            }
        }
        Ok(())
    }

    fn on_ua(&mut self, frame: Frame<'_>) -> Result<(), Error> {
        if frame.dlci == frame::CONTROL_DLCI {
            match self.mux_state {
                MuxState::WaitUa => {
                    self.on_mux_open()?;
                }
                MuxState::Closing => {
                    self.finish_mux_close();
                }
                _ => {}
            }
            return Ok(());
        }

        let Some(index) = self.dlc_index(frame.dlci) else {
            warn!(
                "rfcomm",
                "unexpected ua",
                u8("dlci", frame.dlci),
                text("unknown dlci")
            );
            return Ok(());
        };
        match self.dlcs[index].state {
            DlcState::WaitUa => {
                self.open_dlc(index)?;
            }
            DlcState::Closing => {
                self.finish_close(index, Status::CONNECTION_TERMINATED_BY_LOCAL_HOST);
            }
            DlcState::Incoming | DlcState::WaitPnResponse | DlcState::WaitSabm | DlcState::Open => {
                debug!(
                    "rfcomm",
                    "unexpected ua",
                    u8("dlci", frame.dlci),
                    text("no ua outstanding")
                );
            }
        }
        Ok(())
    }

    fn on_dm(&mut self, frame: Frame<'_>) -> Result<(), Error> {
        if frame.dlci == frame::CONTROL_DLCI {
            warn!(
                "rfcomm",
                "multiplexer rejected by peer",
                text("dm on control dlci")
            );
            self.abort_mux(Status::CONNECTION_REJECTED_LIMITED_RESOURCES);
            return Ok(());
        }
        let Some(index) = self.dlc_index(frame.dlci) else {
            warn!(
                "rfcomm",
                "unexpected dm",
                u8("dlci", frame.dlci),
                text("unknown dlci")
            );
            return Ok(());
        };
        let reason = match self.dlcs[index].state {
            DlcState::WaitPnResponse | DlcState::WaitSabm | DlcState::WaitUa => {
                Status::CONNECTION_REJECTED_LIMITED_RESOURCES
            }
            _ => Status::REMOTE_USER_TERMINATED_CONNECTION,
        };
        self.finish_close(index, reason);
        self.pump_tx();
        Ok(())
    }

    fn on_disc(&mut self, frame: Frame<'_>) -> Result<(), Error> {
        if frame.dlci == frame::CONTROL_DLCI {
            self.send_control(0, FrameType::Ua, true, self.response_bit())?;
            self.abort_mux(Status::REMOTE_USER_TERMINATED_CONNECTION);
            return Ok(());
        }

        let Some(index) = self.dlc_index(frame.dlci) else {
            warn!(
                "rfcomm",
                "unexpected disc",
                u8("dlci", frame.dlci),
                text("unknown dlci")
            );
            self.send_control(frame.dlci, FrameType::Dm, true, self.response_bit())?;
            return Ok(());
        };
        self.send_control(frame.dlci, FrameType::Ua, true, self.response_bit())?;
        let reason = if matches!(self.dlcs[index].state, DlcState::Closing) {
            Status::CONNECTION_TERMINATED_BY_LOCAL_HOST
        } else {
            Status::REMOTE_USER_TERMINATED_CONNECTION
        };
        self.finish_close(index, reason);
        self.pump_tx();
        Ok(())
    }

    fn on_mcc(&mut self, info: &[u8]) -> Result<(), Error> {
        if info.is_empty() {
            // Some peers use an empty UIH on DLCI 0 as a keepalive.
            return Ok(());
        }
        let mcc = match Mcc::parse(info) {
            Ok(mcc) => mcc,
            Err(error) => {
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                warn!(
                    "rfcomm",
                    "mcc rejected",
                    text("malformed command"),
                    dec("protocol_errors", self.protocol_errors)
                );
                return Err(error.into());
            }
        };
        match mcc.kind {
            MccType::Pn => self.on_pn(mcc),
            MccType::Msc => self.on_msc(mcc),
            MccType::Rpn => self.on_rpn(mcc),
            MccType::Rls => self.on_rls(mcc),
            MccType::Fcon | MccType::Fcoff => self.on_flow_control(mcc),
            MccType::Test => self.on_test(mcc),
            MccType::Nsc => Ok(()),
            MccType::Unknown(_) => {
                // The NSC response echoes the offending type octet.
                self.send_mcc(MccType::Nsc, false, &[mcc.type_octet])
            }
        }
    }

    fn on_pn(&mut self, mcc: Mcc<'_>) -> Result<(), Error> {
        let pn = Pn::parse(mcc.value)?;
        if pn.dlci == frame::CONTROL_DLCI || !frame::is_data_dlci(pn.dlci) {
            if mcc.command {
                warn!(
                    "rfcomm",
                    "pn rejected",
                    u8("dlci", pn.dlci),
                    text("invalid dlci")
                );
                self.send_control(pn.dlci, FrameType::Dm, true, self.response_bit())?;
            }
            return Ok(());
        }
        let server_channel = frame::server_channel(pn.dlci);

        match self.dlc_index(pn.dlci) {
            None => {
                if !mcc.command {
                    return Ok(());
                }
                if !frame::is_server_channel(server_channel) || !self.is_listening(server_channel) {
                    warn!(
                        "rfcomm",
                        "dlc rejected",
                        u8("dlci", pn.dlci),
                        u8("server_channel", server_channel),
                        text("server channel not listened on")
                    );
                    self.send_control(pn.dlci, FrameType::Dm, true, self.response_bit())?;
                    return Ok(());
                }
                if self.dlcs.len() >= MAX_DLCS {
                    warn!(
                        "rfcomm",
                        "dlc rejected",
                        u8("dlci", pn.dlci),
                        text("no free dlc slot")
                    );
                    self.send_control(pn.dlci, FrameType::Dm, true, self.response_bit())?;
                    return Ok(());
                }
                let mut dlc = Dlc::new(pn.dlci, self.config);
                dlc.peer_pn = Some(pn);
                dlc.accepted = self.config.auto_accept;
                self.dlcs.push(dlc).map_err(|_| Error::NoResources)?;
                let index = self.dlcs.len() - 1;
                if self.config.auto_accept {
                    self.accept_dlc(index)?;
                } else if let Some(handle) = self.handle {
                    self.emit(EventMeta::Incoming {
                        handle,
                        dlci: pn.dlci,
                        server_channel,
                    });
                }
            }
            Some(index) => {
                if mcc.command {
                    self.dlcs[index].peer_pn = Some(pn);
                    match self.dlcs[index].state {
                        DlcState::Incoming => {}
                        DlcState::WaitPnResponse => {
                            self.apply_pn(index, pn);
                            self.send_pn_response(index)?;
                            self.send_sabm(index)?;
                        }
                        DlcState::WaitSabm => {
                            self.apply_pn(index, pn);
                            self.send_pn_response(index)?;
                        }
                        DlcState::Open => {
                            self.apply_pn(index, pn);
                            self.send_pn_response(index)?;
                        }
                        DlcState::WaitUa | DlcState::Closing => {}
                    }
                } else if matches!(self.dlcs[index].state, DlcState::WaitPnResponse) {
                    self.apply_pn(index, pn);
                    self.send_sabm(index)?;
                } else {
                    self.apply_pn(index, pn);
                }
            }
        }
        Ok(())
    }

    fn on_msc(&mut self, mcc: Mcc<'_>) -> Result<(), Error> {
        let msc = Msc::parse(mcc.value)?;
        let Some(index) = self.dlc_index(msc.dlci) else {
            if mcc.command {
                let mut value = [0u8; Msc::LEN];
                msc.encode(&mut value);
                self.send_mcc(MccType::Msc, false, &value)?;
            }
            return Ok(());
        };
        self.dlcs[index].remote_signals = msc.signals;
        if !self.dlcs[index].credit_based {
            self.dlcs[index].remote_flow_control = msc.flow_control();
        }
        if mcc.command {
            let mut value = [0u8; Msc::LEN];
            msc.encode(&mut value);
            self.send_mcc(MccType::Msc, false, &value)?;
        }
        self.pump_tx();
        Ok(())
    }

    fn on_rpn(&mut self, mcc: Mcc<'_>) -> Result<(), Error> {
        if !mcc.command {
            return Ok(());
        }
        if mcc.value.len() == 1 {
            let dlci = frame::dlci(mcc.value[0]);
            let mut value = [0u8; Rpn::LEN];
            Rpn::default_for(dlci).encode(&mut value);
            return self.send_mcc(MccType::Rpn, false, &value);
        }
        let rpn = Rpn::parse(mcc.value)?;
        let mut value = [0u8; Rpn::LEN];
        rpn.encode(&mut value);
        // Echo the requested settings; the port is a byte stream to this
        // profile, so the serial parameters do not change frame handling.
        self.send_mcc(MccType::Rpn, false, &value)
    }

    fn on_rls(&mut self, mcc: Mcc<'_>) -> Result<(), Error> {
        if !mcc.command {
            return Ok(());
        }
        let rls = Rls::parse(mcc.value)?;
        let mut value = [0u8; Rls::LEN];
        rls.encode(&mut value);
        self.send_mcc(MccType::Rls, false, &value)
    }

    fn on_flow_control(&mut self, mcc: Mcc<'_>) -> Result<(), Error> {
        if !mcc.command {
            return Ok(());
        }
        self.flow_off = matches!(mcc.kind, MccType::Fcoff);
        debug!(
            "rfcomm",
            "aggregate flow control",
            bool("flow_off", self.flow_off)
        );
        self.send_mcc(mcc.kind, false, &[])?;
        if !self.flow_off {
            self.pump_tx();
        }
        Ok(())
    }

    fn on_test(&mut self, mcc: Mcc<'_>) -> Result<(), Error> {
        if !mcc.command {
            return Ok(());
        }
        let value = &mcc.value[..mcc.value.len().min(mcc::MAX_VALUE_LEN)];
        self.send_mcc(MccType::Test, false, value)
    }

    fn on_data(&mut self, frame: Frame<'_>) -> Result<(), Error> {
        let Some(index) = self.dlc_index(frame.dlci) else {
            warn!(
                "rfcomm",
                "unexpected data",
                u8("dlci", frame.dlci),
                text("unknown dlci")
            );
            self.send_control(frame.dlci, FrameType::Dm, true, self.response_bit())?;
            return Ok(());
        };
        if self.dlcs[index].state != DlcState::Open {
            warn!(
                "rfcomm",
                "unexpected data",
                u8("dlci", frame.dlci),
                text("dlc not open")
            );
            self.send_control(frame.dlci, FrameType::Dm, true, self.response_bit())?;
            return Ok(());
        }

        if let Some(credits) = frame.credit
            && self.dlcs[index].credit_based
        {
            let total = self.dlcs[index]
                .tx_credits
                .saturating_add(u16::from(credits))
                .min(255);
            self.dlcs[index].tx_credits = total;
            if let Some(handle) = self.handle {
                let dlci = self.dlcs[index].dlci;
                self.emit(EventMeta::Credit {
                    handle,
                    dlci,
                    credits,
                });
            }
        }

        if !frame.info.is_empty() {
            if self.dlcs[index].credit_based {
                if self.dlcs[index].rx_credits == 0 {
                    self.protocol_errors = self.protocol_errors.saturating_add(1);
                    warn!(
                        "rfcomm",
                        "receive credits exhausted",
                        u8("dlci", frame.dlci),
                        text("peer exceeded the credit grant")
                    );
                    self.abort_dlc(index, Status::CONNECTION_TERMINATED_BY_LOCAL_HOST);
                    return Err(Error::Protocol);
                }
                self.dlcs[index].rx_credits -= 1;
            }
            let handle = self.handle.ok_or(Error::UnexpectedState)?;
            let dlci = self.dlcs[index].dlci;
            self.emit_data(handle, dlci, frame.info);
            self.replenish_credits(index);
        }
        self.pump_tx();
        Ok(())
    }

    fn replenish_credits(&mut self, index: usize) {
        if !self.dlcs[index].credit_based {
            return;
        }
        let threshold = u16::from(self.config.initial_credits / 2).max(1);
        if self.dlcs[index].rx_credits > threshold {
            return;
        }
        let grant =
            u16::from(self.config.initial_credits).saturating_sub(self.dlcs[index].rx_credits);
        if grant == 0 {
            return;
        }
        let dlci = self.dlcs[index].dlci;
        if self.send_uih(dlci, Some(grant as u8), &[]).is_ok() {
            self.dlcs[index].rx_credits = self.dlcs[index].rx_credits.saturating_add(grant);
            debug!(
                "rfcomm",
                "credits granted",
                u8("dlci", dlci),
                dec("credits", u32::from(grant)),
                dec("rx_credits", u32::from(self.dlcs[index].rx_credits))
            );
        }
    }

    fn send_mcc(&mut self, kind: MccType, command: bool, value: &[u8]) -> Result<(), Error> {
        let mut info = [0u8; 2 + mcc::MAX_VALUE_LEN];
        let len = mcc::encode_info(&mut info, kind, command, value)?;
        self.send_uih(frame::CONTROL_DLCI, None, &info[..len])
    }

    fn send_uih(&mut self, frame_dlci: u8, credit: Option<u8>, info: &[u8]) -> Result<(), Error> {
        let control = frame::control(FrameType::Uih, credit.is_some());
        self.queue_frame(frame_dlci, self.command_bit(), control, credit, info)
    }

    fn send_control(
        &mut self,
        frame_dlci: u8,
        frame_type: FrameType,
        pf: bool,
        command: bool,
    ) -> Result<(), Error> {
        let control = frame::control(frame_type, pf);
        self.queue_frame(frame_dlci, command, control, None, &[])
    }

    fn queue_frame(
        &mut self,
        frame_dlci: u8,
        command: bool,
        control: u8,
        credit: Option<u8>,
        info: &[u8],
    ) -> Result<(), Error> {
        let cid = self.cid.ok_or(Error::UnexpectedState)?;
        let mut buffer = [0u8; MAX_FRAME_TOTAL];
        let len = frame::encode(&mut buffer, frame_dlci, command, control, credit, info)?;
        self.queue_send(cid, &buffer[..len])
    }

    fn queue_connect(&mut self) -> Result<(), Error> {
        let handle = self.handle.ok_or(Error::UnexpectedState)?;
        self.queue_action(ActionMeta::Connect {
            handle,
            psm: frame::PSM,
            params: self.config.l2cap_params,
        })
    }

    fn queue_accept(&mut self, cid: ChannelId) -> Result<(), Error> {
        self.queue_action(ActionMeta::Accept {
            cid,
            params: self.config.l2cap_params,
        })
    }

    fn queue_reject(&mut self, cid: ChannelId, result: ConnectionResult) -> Result<(), Error> {
        self.queue_action(ActionMeta::Reject { cid, result })
    }

    fn queue_disconnect(&mut self, cid: ChannelId) -> Result<(), Error> {
        self.queue_action(ActionMeta::Disconnect { cid })
    }

    fn queue_action(&mut self, action: ActionMeta) -> Result<(), Error> {
        self.actions
            .push_back(action)
            .map_err(|_| Error::WouldBlock)
    }

    fn queue_send(&mut self, cid: ChannelId, data: &[u8]) -> Result<(), Error> {
        if self.actions.is_full() {
            debug!("rfcomm", "transmit deferred", text("action queue full"));
            return Err(Error::WouldBlock);
        }
        if self.pending_sends == 0 {
            self.action_data_len = 0;
        }
        let end = self.action_data_len + data.len();
        if end > ACTION_DATA_LEN {
            warn!(
                "rfcomm",
                "transmit rejected",
                text("action data buffer full")
            );
            return Err(Error::NoResources);
        }
        self.action_data[self.action_data_len..end].copy_from_slice(data);
        let offset = self.action_data_len;
        self.action_data_len = end;
        self.actions
            .push_back(ActionMeta::Send {
                cid,
                offset,
                len: data.len(),
            })
            .map_err(|_| Error::WouldBlock)?;
        self.pending_sends = self.pending_sends.saturating_add(1);
        Ok(())
    }

    fn pump_tx(&mut self) {
        if !matches!(self.mux_state, MuxState::Open) || self.flow_off || self.dlcs.is_empty() {
            return;
        }
        let Some(cid) = self.cid else {
            return;
        };
        let count = self.dlcs.len();
        let mut progress = true;
        while progress {
            progress = false;
            for offset in 0..count {
                let index = (self.tx_cursor + offset) % count;
                let (dlci, max_payload) = {
                    let dlc = &self.dlcs[index];
                    if dlc.state != DlcState::Open
                        || dlc.tx.is_empty()
                        || dlc.remote_flow_control
                        || (dlc.credit_based && dlc.tx_credits == 0)
                    {
                        continue;
                    }
                    let max = usize::from(dlc.peer_mtu)
                        .min(usize::from(self.local_frame_size))
                        .min(usize::from(self.peer_l2cap_mtu).saturating_sub(5))
                        .clamp(1, MAX_FRAME_PAYLOAD);
                    (dlc.dlci, max)
                };
                if self.actions.is_full() {
                    return;
                }
                let len = self.dlcs[index].tx.len().min(max_payload);
                if len == 0 {
                    continue;
                }
                let mut info = [0u8; MAX_FRAME_PAYLOAD];
                for (slot, byte) in info.iter_mut().take(len).enumerate() {
                    *byte = *self.dlcs[index].tx.get(slot).unwrap_or(&0);
                }
                let mut buffer = [0u8; MAX_FRAME_TOTAL];
                let Ok(encoded) = frame::encode(
                    &mut buffer,
                    dlci,
                    self.command_bit(),
                    frame::control(FrameType::Uih, false),
                    None,
                    &info[..len],
                ) else {
                    return;
                };
                if self.queue_send(cid, &buffer[..encoded]).is_err() {
                    return;
                }
                let dlc = &mut self.dlcs[index];
                for _ in 0..len {
                    let _ = dlc.tx.pop_front();
                }
                if dlc.credit_based {
                    dlc.tx_credits = dlc.tx_credits.saturating_sub(1);
                }
                progress = true;
            }
            if !self.dlcs.is_empty() {
                self.tx_cursor = (self.tx_cursor + 1) % self.dlcs.len();
            }
        }
    }

    fn pump_rx(&mut self) {
        loop {
            if self.rx_backlog.is_empty() {
                break;
            }
            let total = match frame::frame_len(self.rx_backlog.as_slice()) {
                Ok(total) => total,
                Err(error) => {
                    self.protocol_errors = self.protocol_errors.saturating_add(1);
                    warn!(
                        "rfcomm",
                        "frame rejected",
                        text(frame_error_label(error)),
                        dec("protocol_errors", self.protocol_errors)
                    );
                    self.rx_backlog.clear();
                    self.emit(EventMeta::Error(Error::Frame(error)));
                    break;
                }
            };
            if total > MAX_FRAME_TOTAL {
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                warn!(
                    "rfcomm",
                    "frame rejected",
                    text("frame too large"),
                    dec("protocol_errors", self.protocol_errors)
                );
                self.rx_backlog.clear();
                self.emit(EventMeta::Error(Error::Frame(FrameError::InvalidLength)));
                break;
            }
            if self.rx_backlog.len() < total {
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                warn!(
                    "rfcomm",
                    "frame rejected",
                    text("frame split across l2cap sdus"),
                    dec("protocol_errors", self.protocol_errors)
                );
                self.rx_backlog.clear();
                self.emit(EventMeta::Error(Error::Frame(FrameError::Incomplete)));
                break;
            }

            let mut buffer = [0u8; MAX_FRAME_TOTAL];
            self.rx_backlog.copy_prefix(&mut buffer[..total]);
            let (frame, consumed) = match frame::parse(&buffer[..total]) {
                Ok(parsed) => parsed,
                Err(error) => {
                    self.protocol_errors = self.protocol_errors.saturating_add(1);
                    warn!(
                        "rfcomm",
                        "frame rejected",
                        text(frame_error_label(error)),
                        dec("protocol_errors", self.protocol_errors)
                    );
                    self.rx_backlog.clear();
                    self.emit(EventMeta::Error(Error::Frame(error)));
                    break;
                }
            };
            if !self.can_process(&frame) {
                break;
            }
            self.rx_backlog.remove_prefix(consumed);
            if let Err(error) = self.handle_frame(frame) {
                self.emit(EventMeta::Error(error));
            }
        }
    }

    fn can_process(&self, frame: &Frame<'_>) -> bool {
        let event_slots = match frame.frame_type {
            FrameType::Uih if frame.dlci != frame::CONTROL_DLCI => {
                let chunks = frame.info.len().div_ceil(MAX_DATA_EVENT);
                chunks + usize::from(frame.credit.is_some())
            }
            _ => 1,
        };
        if self.events.len() + event_slots > MAX_EVENTS {
            return false;
        }
        let needs_action = match frame.frame_type {
            FrameType::Sabm => 3,
            FrameType::Disc => 2,
            FrameType::Dm if frame.dlci == frame::CONTROL_DLCI => 1,
            FrameType::Dm => 0,
            FrameType::Ua if frame.dlci == frame::CONTROL_DLCI => {
                1 + self.pending_outbound.len().min(MAX_DLCS)
            }
            FrameType::Ua => 1,
            FrameType::Uih if frame.dlci == frame::CONTROL_DLCI => 3,
            _ => 0,
        };
        if needs_action > 0 {
            if self.actions.len() + needs_action > MAX_ACTIONS {
                return false;
            }
            if self.action_data_len + needs_action * MAX_CONTROL_FRAME > ACTION_DATA_LEN {
                return false;
            }
        }
        true
    }

    fn handle_frame(&mut self, frame: Frame<'_>) -> Result<(), Error> {
        match frame.frame_type {
            FrameType::Sabm => self.on_sabm(frame),
            FrameType::Disc => self.on_disc(frame),
            FrameType::Ua => self.on_ua(frame),
            FrameType::Dm => self.on_dm(frame),
            FrameType::Uih if frame.dlci == frame::CONTROL_DLCI => self.on_mcc(frame.info),
            FrameType::Uih => self.on_data(frame),
            FrameType::Unknown(_) => Ok(()),
        }
    }

    fn finish_close(&mut self, index: usize, reason: Status) {
        let handle = self.handle;
        let dlci = self.dlcs[index].dlci;
        let _ = self.dlcs.remove(index);
        if let Some(handle) = handle {
            info!(
                "rfcomm",
                "dlc closed",
                u8("dlci", dlci),
                u8("reason", reason.raw())
            );
            self.emit(EventMeta::Closed {
                handle,
                dlci,
                reason,
            });
        }
    }

    fn abort_dlc(&mut self, index: usize, reason: Status) {
        let dlci = self.dlcs[index].dlci;
        let _ = self.send_control(dlci, FrameType::Disc, true, self.command_bit());
        self.finish_close(index, reason);
    }

    fn abort_mux(&mut self, reason: Status) {
        let cid = self.cid;
        self.close_all(reason);
        self.reset_link(false);
        if let Some(cid) = cid {
            let _ = self.queue_disconnect(cid);
        }
    }

    fn finish_mux_close(&mut self) {
        let cid = self.cid;
        self.reset_link(false);
        if let Some(cid) = cid {
            let _ = self.queue_disconnect(cid);
        }
    }

    fn close_all(&mut self, reason: Status) {
        let handle = self.handle;
        if !matches!(self.mux_state, MuxState::Closed)
            && let Some(handle) = handle
        {
            info!("rfcomm", "multiplexer closed", u8("reason", reason.raw()));
            self.emit(EventMeta::Closed {
                handle,
                dlci: 0,
                reason,
            });
        }
        while let Some(dlc) = self.dlcs.pop() {
            if let Some(handle) = handle {
                info!(
                    "rfcomm",
                    "dlc closed",
                    u8("dlci", dlc.dlci),
                    u8("reason", reason.raw())
                );
                self.emit(EventMeta::Closed {
                    handle,
                    dlci: dlc.dlci,
                    reason,
                });
            }
        }
    }

    fn reset_link(&mut self, clear_handle: bool) {
        self.cid = None;
        self.mux_state = MuxState::Closed;
        self.mux_deadline = None;
        self.mux_retries = 0;
        self.peer_l2cap_mtu = self.config.l2cap_params.mtu;
        self.local_frame_size = self.config.max_frame_size;
        self.flow_off = false;
        self.role = None;
        self.dlcs.clear();
        self.pending_outbound.clear();
        self.actions.clear();
        self.action_data_len = 0;
        self.pending_sends = 0;
        self.rx_backlog.clear();
        self.tx_cursor = 0;
        if clear_handle {
            self.handle = None;
        }
    }

    fn emit(&mut self, event: EventMeta) {
        if self.events.push_back(event).is_err() {
            self.events_dropped = self.events_dropped.saturating_add(1);
        }
    }

    fn emit_data(&mut self, handle: ConnHandle, dlci: u8, payload: &[u8]) {
        for chunk in payload.chunks(MAX_DATA_EVENT) {
            let mut data = [0u8; MAX_DATA_EVENT];
            data[..chunk.len()].copy_from_slice(chunk);
            if self
                .events
                .push_back(EventMeta::Data {
                    handle,
                    dlci,
                    len: chunk.len() as u16,
                    data,
                })
                .is_err()
            {
                self.events_dropped = self.events_dropped.saturating_add(1);
            }
        }
    }

    fn dlc_index(&self, dlci: u8) -> Option<usize> {
        self.dlcs.iter().position(|dlc| dlc.dlci == dlci)
    }

    fn command_bit(&self) -> bool {
        matches!(self.role, Some(RfcommRole::Initiator))
    }

    fn response_bit(&self) -> bool {
        matches!(self.role, Some(RfcommRole::Acceptor))
    }
}

impl<
    const MAX_DLCS: usize,
    const TX_CAPACITY: usize,
    const RX_BACKLOG: usize,
    const MAX_EVENTS: usize,
> CoreEventHandler for RfcommSession<MAX_DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>
{
    type Error = Error;

    fn owned_psms(&self) -> &[u16] {
        &[crate::PSM]
    }

    fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Self::Error> {
        RfcommSession::handle_core_event(self, now, event)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handle(raw: u16) -> ConnHandle {
        ConnHandle::new(raw).unwrap()
    }

    fn channel(raw: u16) -> ChannelId {
        ChannelId::new(raw).unwrap()
    }

    fn config() -> RfcommConfig {
        RfcommConfig {
            response_timeout: Duration::from_secs(1),
            ..RfcommConfig::default()
        }
    }

    #[test]
    fn default_configuration_is_valid() {
        assert_eq!(RfcommConfig::default().validate(), Ok(()));
        assert_eq!(
            RfcommConfig {
                max_frame_size: 0,
                ..RfcommConfig::default()
            }
            .validate(),
            Err(Error::InvalidParameter)
        );
        assert_eq!(
            RfcommConfig {
                max_frame_size: 700,
                l2cap_params: L2capChannelParams::basic(600),
                ..RfcommConfig::default()
            }
            .validate(),
            Err(Error::InvalidParameter)
        );
    }

    #[test]
    fn default_configuration_requests_basic_l2cap() {
        let config = RfcommConfig::default();
        assert_eq!(config.l2cap_params.mode, bt_classic_core::L2capMode::Basic);
        assert_eq!(config.l2cap_params.mtu, DEFAULT_L2CAP_MTU);
    }

    #[test]
    fn outbound_connect_uses_configured_l2cap_params() {
        let mut config = config();
        config.l2cap_params =
            L2capChannelParams::enhanced_retransmission(672, bt_classic_core::ErtmParams::new());
        let mut session = RfcommSession::<8, 256, 512, 8>::new(config).unwrap();
        let conn = handle(1);
        session.connect(Instant::ZERO, conn, 3).unwrap();
        match session.poll_action().unwrap() {
            L2capAction::Connect { params, .. } => {
                assert_eq!(
                    params.mode,
                    bt_classic_core::L2capMode::EnhancedRetransmission
                );
                assert_eq!(params.mtu, 672);
            }
            other => panic!("unexpected action {other:?}"),
        }
    }

    #[test]
    fn outbound_sequence_starts_l2cap_then_sabm() {
        let mut session = RfcommSession::<8, 256, 512, 8>::new(config()).unwrap();
        let conn = handle(1);
        session.connect(Instant::ZERO, conn, 3).unwrap();
        match session.poll_action().unwrap() {
            L2capAction::Connect {
                handle: action_handle,
                psm,
                ..
            } => {
                assert_eq!(action_handle, conn);
                assert_eq!(psm, frame::PSM);
            }
            other => panic!("unexpected action {other:?}"),
        }
        let cid = channel(0x40);
        session
            .handle_core_event(
                Instant::from_micros(10),
                &Event::L2capChannelOpened {
                    handle: conn,
                    cid,
                    psm: frame::PSM,
                    mtu: 672,
                    direction: ChannelDirection::Outbound,
                },
            )
            .unwrap();
        match session.poll_action().unwrap() {
            L2capAction::Send {
                cid: action_cid,
                data,
            } => {
                assert_eq!(action_cid, cid);
                assert_eq!(data[0], 0x03);
                assert_eq!(data[1], 0x3f);
            }
            other => panic!("unexpected action {other:?}"),
        }
    }

    #[test]
    fn incoming_request_is_rejected_without_a_listener() {
        let mut session = RfcommSession::<8, 256, 512, 8>::new(config()).unwrap();
        let conn = handle(1);
        let cid = channel(0x40);
        session
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capChannelRequest {
                    handle: conn,
                    cid,
                    psm: frame::PSM,
                },
            )
            .unwrap();
        match session.poll_action().unwrap() {
            L2capAction::Reject {
                cid: action_cid,
                result,
            } => {
                assert_eq!(action_cid, cid);
                assert_eq!(result, ConnectionResult::PsmNotSupported);
            }
            other => panic!("unexpected action {other:?}"),
        }
    }

    #[test]
    fn listening_accepts_the_incoming_channel() {
        let mut session = RfcommSession::<8, 256, 512, 8>::new(config()).unwrap();
        let conn = handle(1);
        let cid = channel(0x40);
        session.listen(Instant::ZERO, conn, 1).unwrap();
        session
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capChannelRequest {
                    handle: conn,
                    cid,
                    psm: frame::PSM,
                },
            )
            .unwrap();
        match session.poll_action().unwrap() {
            L2capAction::Accept {
                cid: action_cid, ..
            } => assert_eq!(action_cid, cid),
            other => panic!("unexpected action {other:?}"),
        }
    }

    #[test]
    fn pn_without_credit_flow_control_is_accepted_without_credits() {
        let mut session = RfcommSession::<8, 256, 512, 8>::new(config()).unwrap();
        let conn = handle(1);
        let cid = channel(0x40);
        session.listen(Instant::ZERO, conn, 3).unwrap();
        session
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capChannelRequest {
                    handle: conn,
                    cid,
                    psm: frame::PSM,
                },
            )
            .unwrap();
        while session.poll_action().is_some() {}
        session
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capChannelOpened {
                    handle: conn,
                    cid,
                    psm: frame::PSM,
                    mtu: 672,
                    direction: ChannelDirection::Inbound,
                },
            )
            .unwrap();

        let pn = Pn {
            dlci: 6,
            flow_control: 0,
            priority: 0,
            ack_timer: 0,
            max_frame_size: 127,
            max_retransmissions: 0,
            credits: 0,
        };
        let mut value = [0u8; Pn::LEN];
        pn.encode(&mut value);
        let mut info = [0u8; 16];
        let info_len = mcc::encode_info(&mut info, MccType::Pn, true, &value).unwrap();
        let mut frame_buf = [0u8; 32];
        let frame_len = frame::encode(
            &mut frame_buf,
            0,
            true,
            frame::control(FrameType::Uih, false),
            None,
            &info[..info_len],
        )
        .unwrap();
        session
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capData {
                    handle: conn,
                    cid,
                    data: &frame_buf[..frame_len],
                },
            )
            .unwrap();

        let mut incoming = None;
        while let Some(event) = session.poll_event() {
            if let RfcommEvent::Incoming { dlci, .. } = event {
                incoming = Some(dlci);
            }
        }
        let dlci = incoming.expect("PN command must report an incoming DLC");
        session.accept(Instant::ZERO, dlci).unwrap();

        let mut response = [0u8; 32];
        let mut response_len = 0;
        while let Some(action) = session.poll_action() {
            if let L2capAction::Send { data, .. } = action {
                response[..data.len()].copy_from_slice(data);
                response_len = data.len();
                break;
            }
        }
        assert!(response_len > 0);
        let (frame, _) = frame::parse(&response[..response_len]).unwrap();
        let mcc = Mcc::parse(frame.info).unwrap();
        let response_pn = Pn::parse(mcc.value).unwrap();
        assert_eq!(response_pn.flow_control, 0);
        assert_eq!(response_pn.credits, 0);
    }

    fn control_frame(frame_dlci: u8, command: bool, control: u8) -> std::vec::Vec<u8> {
        let mut buffer = [0u8; 8];
        let len = frame::encode(&mut buffer, frame_dlci, command, control, None, &[]).unwrap();
        buffer[..len].to_vec()
    }

    fn uih_frame(frame_dlci: u8, command: bool, info: &[u8]) -> std::vec::Vec<u8> {
        let mut buffer = [0u8; 64];
        let len = frame::encode(
            &mut buffer,
            frame_dlci,
            command,
            frame::control(FrameType::Uih, false),
            None,
            info,
        )
        .unwrap();
        buffer[..len].to_vec()
    }

    fn pn_frame(pn: Pn, command: bool) -> std::vec::Vec<u8> {
        let mut value = [0u8; Pn::LEN];
        pn.encode(&mut value);
        let mut info = [0u8; 16];
        let len = mcc::encode_info(&mut info, MccType::Pn, command, &value).unwrap();
        uih_frame(0, true, &info[..len])
    }

    fn drain_actions(session: &mut RfcommSession<8, 256, 512, 8>) {
        while session.poll_action().is_some() {}
    }

    fn drain_sends(
        session: &mut RfcommSession<8, 256, 512, 8>,
    ) -> std::vec::Vec<std::vec::Vec<u8>> {
        let mut sends = std::vec::Vec::new();
        while let Some(action) = session.poll_action() {
            if let L2capAction::Send { data, .. } = action {
                sends.push(data.to_vec());
            }
        }
        sends
    }

    /// Opens the multiplexer as the acceptor and drains the UA and events.
    fn open_inbound_mux(
        session: &mut RfcommSession<8, 256, 512, 8>,
        conn: ConnHandle,
        cid: ChannelId,
    ) {
        session.listen(Instant::ZERO, conn, 3).unwrap();
        session
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capChannelRequest {
                    handle: conn,
                    cid,
                    psm: frame::PSM,
                },
            )
            .unwrap();
        drain_actions(session);
        session
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capChannelOpened {
                    handle: conn,
                    cid,
                    psm: frame::PSM,
                    mtu: 672,
                    direction: ChannelDirection::Inbound,
                },
            )
            .unwrap();
        let sabm = control_frame(0, true, frame::control(FrameType::Sabm, true));
        session
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capData {
                    handle: conn,
                    cid,
                    data: &sabm,
                },
            )
            .unwrap();
        drain_actions(session);
        while session.poll_event().is_some() {}
    }

    #[test]
    fn empty_uih_on_the_control_channel_is_a_keepalive() {
        let mut session = RfcommSession::<8, 256, 512, 8>::new(config()).unwrap();
        let conn = handle(1);
        let cid = channel(0x40);
        open_inbound_mux(&mut session, conn, cid);

        let keepalive = uih_frame(0, true, &[]);
        session
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capData {
                    handle: conn,
                    cid,
                    data: &keepalive,
                },
            )
            .unwrap();

        assert_eq!(session.protocol_errors(), 0);
        assert!(session.poll_event().is_none());
    }

    #[test]
    fn pn_with_a_zero_frame_size_uses_the_local_frame_size() {
        let mut session = RfcommSession::<8, 256, 512, 8>::new(config()).unwrap();
        let conn = handle(1);
        let cid = channel(0x40);
        session.listen(Instant::ZERO, conn, 3).unwrap();
        session
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capChannelRequest {
                    handle: conn,
                    cid,
                    psm: frame::PSM,
                },
            )
            .unwrap();
        drain_actions(&mut session);
        session
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capChannelOpened {
                    handle: conn,
                    cid,
                    psm: frame::PSM,
                    mtu: 672,
                    direction: ChannelDirection::Inbound,
                },
            )
            .unwrap();

        // Some peers leave the frame size out of the PN command.
        let pn = Pn {
            dlci: 6,
            flow_control: mcc::PN_FLOW_CONTROL_COMMAND,
            priority: 0,
            ack_timer: 0,
            max_frame_size: 0,
            max_retransmissions: 0,
            credits: 7,
        };
        let frame_bytes = pn_frame(pn, true);
        session
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capData {
                    handle: conn,
                    cid,
                    data: &frame_bytes,
                },
            )
            .unwrap();

        let mut incoming = None;
        while let Some(event) = session.poll_event() {
            if let RfcommEvent::Incoming { dlci, .. } = event {
                incoming = Some(dlci);
            }
        }
        session
            .accept(
                Instant::ZERO,
                incoming.expect("PN must report an incoming DLC"),
            )
            .unwrap();

        let sends = drain_sends(&mut session);
        let response = sends
            .iter()
            .find_map(|bytes| {
                let (decoded, _) = frame::parse(bytes).ok()?;
                let mcc = Mcc::parse(decoded.info).ok()?;
                (mcc.kind == MccType::Pn && !mcc.command).then(|| Pn::parse(mcc.value).unwrap())
            })
            .expect("a PN response must be sent");
        assert_eq!(response.flow_control, mcc::PN_FLOW_CONTROL_RESPONSE);
        assert_eq!(response.max_frame_size, config().max_frame_size);
        assert_eq!(response.credits, config().initial_credits);
    }

    #[test]
    fn a_peer_may_open_the_dlc_before_answering_pn() {
        let mut session = RfcommSession::<8, 256, 512, 8>::new(config()).unwrap();
        let conn = handle(1);
        let cid = channel(0x40);
        session.connect(Instant::ZERO, conn, 3).unwrap();
        match session.poll_action().unwrap() {
            L2capAction::Connect {
                handle: action_handle,
                psm,
                ..
            } => {
                assert_eq!(action_handle, conn);
                assert_eq!(psm, frame::PSM);
            }
            other => panic!("unexpected action {other:?}"),
        }
        session
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capChannelOpened {
                    handle: conn,
                    cid,
                    psm: frame::PSM,
                    mtu: 672,
                    direction: ChannelDirection::Outbound,
                },
            )
            .unwrap();
        assert!(
            drain_sends(&mut session)
                .iter()
                .any(|bytes| { frame::parse(bytes).unwrap().0.frame_type == FrameType::Sabm }),
            "the multiplexer SABM must be sent"
        );

        let ua = control_frame(0, false, frame::control(FrameType::Ua, true));
        session
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capData {
                    handle: conn,
                    cid,
                    data: &ua,
                },
            )
            .unwrap();
        assert!(
            drain_sends(&mut session).iter().any(|bytes| {
                let (decoded, _) = frame::parse(bytes).unwrap();
                Mcc::parse(decoded.info)
                    .map(|mcc| mcc.kind == MccType::Pn && mcc.command)
                    .unwrap_or(false)
            }),
            "the PN command must be sent"
        );
        while session.poll_event().is_some() {}

        // The peer opens the DLC without waiting for, or answering, our PN.
        let sabm = control_frame(6, false, frame::control(FrameType::Sabm, true));
        session
            .handle_core_event(
                Instant::ZERO,
                &Event::L2capData {
                    handle: conn,
                    cid,
                    data: &sabm,
                },
            )
            .unwrap();

        let sends = drain_sends(&mut session);
        let response = sends
            .iter()
            .find_map(|bytes| {
                let (decoded, _) = frame::parse(bytes).ok()?;
                let mcc = Mcc::parse(decoded.info).ok()?;
                (mcc.kind == MccType::Pn && !mcc.command).then(|| Pn::parse(mcc.value).unwrap())
            })
            .expect("a PN response must be sent");
        assert_eq!(response.flow_control, 0, "no credit mode was negotiated");
        assert_eq!(response.credits, 0);

        let mut opened = false;
        while let Some(event) = session.poll_event() {
            if let RfcommEvent::ChannelOpened { dlci: 6, .. } = event {
                opened = true;
            }
        }
        assert!(opened, "the DLC must open on the early SABM");

        // Without a PN answer there are no credits, so the session must have
        // fallen back to non-credit flow control to let data through.
        session.send(6, b"hi").unwrap();
        assert!(
            drain_sends(&mut session).iter().any(|bytes| {
                let (decoded, _) = frame::parse(bytes).unwrap();
                decoded.dlci == 6 && decoded.info == b"hi"
            }),
            "data must be sent without a PN response"
        );
    }
}
