//! The sans-IO RFCOMM multiplexer and data-link connection state machine.
//!
//! One [`RfcommSession`] drives the RFCOMM multiplexer for one ACL connection.
//! The multiplexer runs over a single L2CAP channel on PSM `0x0003`; every data
//! DLC is multiplexed inside that channel with TS 07.10 frames.
//!
//! The application drives the session with core [`Event`] values and applies the
//! returned [`L2capAction`] values to the core `Host`. Actions must be delivered
//! before polling again, matching the contract used by the other profile crates.

use bt_core::{debug, info, warn};

use bt_classic_core::{
    ChannelDirection, ChannelId, ConnectionResult, CoreEventHandler, Event, L2capAction,
    L2capChannelParams, L2capEvent, LinkEvent, OwnerId, PsmPolicy, Registrar, Timeline,
};
use bt_core::collections::{Deque, Vec};
use bt_core::{ConnHandle, Duration, Instant, Status};

use crate::error::{Error, FrameError};
use crate::frame::{self, Frame, FrameType, ServerChannel};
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
/// Data frames that may wait in the action queue, and the bytes they may take.
const MAX_DATA_ACTIONS: usize = 8;
const MAX_DATA_BYTES: usize = 2048;
/// The most control frames that one received frame asks for: a PN response, a
/// UA and an MSC command.
///
/// There is room for them next to the data, so a stream cannot keep the session
/// from answering the peer, or the application from opening and closing DLCs.
const CONTROL_RESERVE: usize = 3;
const MAX_ACTIONS: usize = MAX_DATA_ACTIONS + CONTROL_RESERVE;
const ACTION_DATA_LEN: usize = MAX_DATA_BYTES + CONTROL_RESERVE * MAX_CONTROL_FRAME;
/// A credit grant: address, control, length, credit count and FCS.
const CREDIT_FRAME_LEN: usize = 5;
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
    ///
    /// A peer may have this many frames of [`Self::max_frame_size`] on the way
    /// for each DLC. See [`RfcommSession`] for the receive backlog this needs.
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
    /// The application has ended the DLC, and this frame waits for room.
    Ending(LastFrame),
}

/// The frame that ends a DLC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LastFrame {
    /// DISC for an open DLC, which ends with the answer.
    Disc,
    /// DISC for a DLC that is not open yet, which ends with this frame.
    Cancel,
    /// DM for a DLC that the application rejects, which ends with this frame.
    Reject,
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
        server_channel: ServerChannel,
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
        server_channel: ServerChannel,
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
///
/// Frames wait in the receive backlog while the event queue is full, or while a
/// command of the peer waits for room for its answer. A credit grant does not
/// depend on the space that is left there. To hold all that a peer may send,
/// `RX_BACKLOG` needs `initial_credits * (max_frame_size + 6)` bytes for every
/// DLC that receives at the same time, and some more for commands. The default
/// of 1,024 bytes is enough for one DLC with the default [`RfcommConfig`].
/// An SDU that does not fit is dropped. [`Self::handle_core_event`] returns
/// [`Error::NoResources`] then, [`RfcommEvent::Error`] reports it, and
/// [`Self::rx_dropped`] counts it.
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
    mux_disc_waits: bool,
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
    credit_frame: [u8; CREDIT_FRAME_LEN],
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

mod api;
mod channels;
mod dlc_setup;
mod helpers;
mod ingress;
mod link;
mod polling;
mod pump;
mod teardown;
mod tx;

impl<
    const MAX_DLCS: usize,
    const TX_CAPACITY: usize,
    const RX_BACKLOG: usize,
    const MAX_EVENTS: usize,
> CoreEventHandler for RfcommSession<MAX_DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>
{
    type Error = Error;

    fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Self::Error> {
        RfcommSession::handle_core_event(self, now, event)
    }
}

impl<
    const MAX_DLCS: usize,
    const TX_CAPACITY: usize,
    const RX_BACKLOG: usize,
    const MAX_EVENTS: usize,
> Registrar for RfcommSession<MAX_DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>
{
    fn register<S: bt_classic_core::HostOps>(
        &self,
        stack: &mut S,
        owner: OwnerId,
    ) -> Result<(), Self::Error> {
        self.register_psms(stack, owner).map_err(Error::Core)
    }
}

impl<
    const MAX_DLCS: usize,
    const TX_CAPACITY: usize,
    const RX_BACKLOG: usize,
    const MAX_EVENTS: usize,
> Timeline for RfcommSession<MAX_DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>
{
    fn handle_timeout(&mut self, now: Instant) {
        RfcommSession::handle_timeout(self, now);
    }

    fn next_deadline(&self) -> Option<Instant> {
        RfcommSession::next_deadline(self)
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

    fn server(raw: u8) -> ServerChannel {
        ServerChannel::new(raw).unwrap()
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
        config.l2cap_params = L2capChannelParams::enhanced_retransmission(
            672,
            bt_classic_core::SegmentedParams::new(),
            bt_classic_core::ErtmParams::new(),
        );
        let mut session = RfcommSession::<8, 256, 512, 8>::new(config).unwrap();
        let conn = handle(1);
        session.connect(Instant::ZERO, conn, server(3)).unwrap();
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
        session.connect(Instant::ZERO, conn, server(3)).unwrap();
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
        session.listen(Instant::ZERO, conn, server(1)).unwrap();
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
        session.listen(Instant::ZERO, conn, server(3)).unwrap();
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

    fn drain_actions<const E: usize>(session: &mut RfcommSession<8, 256, 512, E>) {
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
    fn open_inbound_mux<const E: usize>(
        session: &mut RfcommSession<8, 256, 512, E>,
        conn: ConnHandle,
        cid: ChannelId,
    ) {
        session.listen(Instant::ZERO, conn, server(3)).unwrap();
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
        session.listen(Instant::ZERO, conn, server(3)).unwrap();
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
        session.connect(Instant::ZERO, conn, server(3)).unwrap();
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

    type Session = RfcommSession<8, 2048, 1024, 16>;

    /// Carries every queued frame to the other session and returns how many.
    fn carry(from: &mut Session, to: &mut Session) -> usize {
        let mut frames = 0;
        while let Some(action) = from.poll_action() {
            if let L2capAction::Send { cid, data } = action {
                let data = data.to_vec();
                receive(to, &data);
                let ready = Event::L2capTxReady { cid };
                from.handle_core_event(Instant::ZERO, &ready).unwrap();
                frames += 1;
            }
        }
        frames
    }

    /// Adds the opened DLCIs and the received byte count of a session.
    fn collect(session: &mut Session, opened: &mut std::vec::Vec<u8>, received: &mut usize) {
        while let Some(event) = session.poll_event() {
            match event {
                RfcommEvent::ChannelOpened { dlci, .. } => opened.push(dlci),
                RfcommEvent::Data { data, .. } => *received += data.len(),
                _ => {}
            }
        }
    }

    /// Exchanges frames until both sessions are idle and returns the DLCIs that
    /// `a` opened and the bytes that `b` received.
    fn settle(a: &mut Session, b: &mut Session) -> (std::vec::Vec<u8>, usize) {
        let (mut opened, mut received) = (std::vec::Vec::new(), 0);
        loop {
            collect(a, &mut opened, &mut 0);
            collect(b, &mut std::vec::Vec::new(), &mut received);
            if carry(a, b) + carry(b, a) == 0 {
                return (opened, received);
            }
        }
    }

    /// Opens the L2CAP channel that `a` asked for.
    fn open_l2cap(a: &mut Session, b: &mut Session) {
        let (conn, cid, psm) = (handle(1), channel(0x40), frame::PSM);
        let request = Event::L2capChannelRequest {
            handle: conn,
            cid,
            psm,
        };
        b.handle_core_event(Instant::ZERO, &request).unwrap();
        for (session, direction) in [
            (a, ChannelDirection::Outbound),
            (b, ChannelDirection::Inbound),
        ] {
            while session.poll_action().is_some() {}
            let opened = Event::L2capChannelOpened {
                handle: conn,
                cid,
                psm,
                mtu: 672,
                direction,
            };
            session.handle_core_event(Instant::ZERO, &opened).unwrap();
        }
    }

    /// Two sessions that accept every channel they listen on.
    fn sessions(config: RfcommConfig) -> (Session, Session) {
        let config = RfcommConfig {
            auto_accept: true,
            ..config
        };
        (Session::new(config).unwrap(), Session::new(config).unwrap())
    }

    /// Two sessions with server channel 3 of `b` open on the multiplexer of `a`.
    fn connected(config: RfcommConfig) -> (Session, Session) {
        let (mut a, mut b) = sessions(config);
        b.listen(Instant::ZERO, handle(1), server(3)).unwrap();
        a.connect(Instant::ZERO, handle(1), server(3)).unwrap();
        open_l2cap(&mut a, &mut b);
        assert_eq!(settle(&mut a, &mut b).0, [6]);
        (a, b)
    }

    /// Two connected sessions whose credits do not limit a stream.
    fn connected_with_many_credits() -> (Session, Session) {
        connected(RfcommConfig {
            initial_credits: 255,
            ..config()
        })
    }

    fn receive(session: &mut Session, data: &[u8]) {
        let event = Event::L2capData {
            handle: handle(1),
            cid: channel(0x40),
            data,
        };
        session.handle_core_event(Instant::ZERO, &event).unwrap();
    }

    /// Takes one frame of `session`, as an L2CAP channel with room for one SDU
    /// does.
    fn send_one(session: &mut Session) -> std::vec::Vec<u8> {
        let Some(L2capAction::Send { cid, data }) = session.poll_action() else {
            panic!("no frame is waiting");
        };
        let data = data.to_vec();
        let ready = Event::L2capTxReady { cid };
        session.handle_core_event(Instant::ZERO, &ready).unwrap();
        data
    }

    /// Keeps the transmit buffer of DLCI 6 full.
    fn fill(session: &mut Session) {
        while session.tx_free(6) >= 127 {
            session.send(6, &[0; 127]).unwrap();
        }
    }

    /// Streams on DLCI 6 of `from`, whose frames leave one by one, and returns
    /// the DLCIs that `from` and `to` opened meanwhile.
    fn stream(
        from: &mut Session,
        to: &mut Session,
        frames: usize,
    ) -> (std::vec::Vec<u8>, std::vec::Vec<u8>) {
        let (mut opened_from, mut opened_to) = (std::vec::Vec::new(), std::vec::Vec::new());
        for _ in 0..frames {
            fill(from);
            receive(to, &send_one(from));
            carry(to, from);
            collect(from, &mut opened_from, &mut 0);
            collect(to, &mut opened_to, &mut 0);
        }
        (opened_from, opened_to)
    }

    fn send_all(session: &mut Session) -> std::vec::Vec<std::vec::Vec<u8>> {
        let mut frames = std::vec::Vec::new();
        while session.has_action() {
            frames.push(send_one(session));
        }
        frames
    }

    /// The credits that a peer with `held` credits for `dlci` has after it
    /// received `frames`. PN states the count, and a grant adds to it.
    fn credits_after(held: u16, frames: &[std::vec::Vec<u8>], dlci: u8) -> u16 {
        frames.iter().fold(held, |held, bytes| {
            let (frame, _) = frame::parse(bytes).unwrap();
            if frame.dlci == dlci {
                return held + u16::from(frame.credit.unwrap_or(0));
            }
            match Mcc::parse(frame.info) {
                Ok(mcc) if mcc.kind == MccType::Pn => {
                    u16::from(Pn::parse(mcc.value).unwrap().credits)
                }
                _ => held,
            }
        })
    }

    fn pn_with_credits(dlci: u8, flow_control: u8) -> Pn {
        Pn {
            dlci,
            flow_control,
            priority: 0,
            ack_timer: 0,
            max_frame_size: 127,
            max_retransmissions: 0,
            credits: 7,
        }
    }

    fn msc_command(dlci: u8, signals: u8) -> std::vec::Vec<u8> {
        let mut value = [0u8; Msc::LEN];
        Msc { dlci, signals }.encode(&mut value);
        let mut info = [0u8; 16];
        let len = mcc::encode_info(&mut info, MccType::Msc, true, &value).unwrap();
        uih_frame(0, true, &info[..len])
    }

    #[test]
    fn a_long_message_does_not_block_the_next_frames() {
        let (mut a, mut b) = connected(RfcommConfig {
            max_frame_size: 512,
            ..config()
        });
        b.listen(Instant::ZERO, handle(1), server(4)).unwrap();
        for _ in 0..2 {
            b.send(6, &[0; 1700]).unwrap();
            assert_eq!(settle(&mut b, &mut a).1, 1700);
        }

        a.connect(Instant::ZERO, handle(1), server(4)).unwrap();
        assert_eq!(settle(&mut a, &mut b).0, [8]);
    }

    #[test]
    fn a_channel_for_every_dlc_can_wait_for_the_multiplexer() {
        let (mut a, mut b) = sessions(config());
        for raw in 1..=8 {
            b.listen(Instant::ZERO, handle(1), server(raw)).unwrap();
            a.connect(Instant::ZERO, handle(1), server(raw)).unwrap();
        }
        open_l2cap(&mut a, &mut b);
        let (mut opened, _) = settle(&mut a, &mut b);
        opened.sort_unstable();
        assert_eq!(opened, [2, 4, 6, 8, 10, 12, 14, 16]);
    }

    #[test]
    fn a_full_action_queue_does_not_lose_a_credit_grant() {
        let (mut a, mut b) = connected(RfcommConfig {
            initial_credits: 8,
            ..config()
        });
        // Eight frames of `b` and three answers fill its action queue, so there
        // is no room for a grant while eight frames of `a` use up all the
        // credits.
        b.send(6, &[0; 8 * 127]).unwrap();
        for _ in 0..3 {
            receive(&mut b, &msc_command(6, mcc::DEFAULT_V24));
        }
        a.send(6, &[0; 8 * 127]).unwrap();
        carry(&mut a, &mut b);
        assert_eq!(settle(&mut a, &mut b).1, 8 * 127);

        a.send(6, &[0; 8 * 127]).unwrap();
        assert_eq!(settle(&mut a, &mut b).1, 8 * 127);
    }

    #[test]
    fn a_channel_opens_next_to_a_stream() {
        for already_sent in 0..20 {
            // The side that streams answers the peer.
            let (mut a, mut b) = connected_with_many_credits();
            b.listen(Instant::ZERO, handle(1), server(4)).unwrap();
            stream(&mut b, &mut a, already_sent);
            fill(&mut b);
            a.connect(Instant::ZERO, handle(1), server(4)).unwrap();
            carry(&mut a, &mut b);
            assert_eq!(stream(&mut b, &mut a, 30).1, [8], "after {already_sent}");

            // The side that streams asks the peer.
            let (mut a, mut b) = connected_with_many_credits();
            b.listen(Instant::ZERO, handle(1), server(4)).unwrap();
            stream(&mut a, &mut b, already_sent);
            fill(&mut a);
            a.connect(Instant::ZERO, handle(1), server(4)).unwrap();
            assert_eq!(stream(&mut a, &mut b, 30).0, [8], "after {already_sent}");
        }
    }

    #[test]
    fn channels_accepted_at_once_next_to_a_stream_all_open() {
        let dlcis = [8u8, 10, 12, 14, 16];
        for negotiated in [true, false] {
            let (mut a, mut b) = connected_with_many_credits();
            b.config.auto_accept = false;
            for &dlci in &dlcis {
                let server_channel = server(frame::server_channel(dlci));
                b.listen(Instant::ZERO, handle(1), server_channel).unwrap();
            }
            fill(&mut b);
            for &dlci in &dlcis {
                if negotiated {
                    let server_channel = server(frame::server_channel(dlci));
                    a.connect(Instant::ZERO, handle(1), server_channel).unwrap();
                    carry(&mut a, &mut b);
                } else {
                    let sabm = control_frame(dlci, true, frame::control(FrameType::Sabm, true));
                    receive(&mut b, &sabm);
                }
            }
            for &dlci in &dlcis {
                b.accept(Instant::ZERO, dlci).unwrap();
            }
            let mut opened = std::vec::Vec::new();
            if negotiated {
                opened = stream(&mut b, &mut a, 60).0;
            } else {
                for _ in 0..60 {
                    fill(&mut b);
                    send_one(&mut b);
                    collect(&mut b, &mut opened, &mut 0);
                }
            }
            opened.sort_unstable();
            assert_eq!(opened, dlcis, "negotiated: {negotiated}");
        }
    }

    #[test]
    fn a_stream_can_be_closed_at_any_time() {
        for already_sent in 0..20 {
            for whole in [false, true] {
                let (mut a, mut b) = connected_with_many_credits();
                stream(&mut b, &mut a, already_sent);
                fill(&mut b);
                if whole {
                    b.disconnect(Instant::ZERO).unwrap();
                } else {
                    b.close(6).unwrap();
                }
                settle(&mut a, &mut b);
                assert!(a.dlcs.is_empty() && b.dlcs.is_empty());
            }
        }
    }

    /// Leaves no room in the action queue of a session that has DLCI 6 open.
    fn crowd(session: &mut Session) {
        fill(session);
        // Answers to the peer take the places that the data leaves free.
        while session.has_room(1, 1) {
            receive(session, &msc_command(6, mcc::DEFAULT_V24));
        }
    }

    /// Sends everything and returns how many of the frames are like this.
    fn count_sent(session: &mut Session, dlci: u8, frame_type: FrameType) -> usize {
        let frames = send_all(session);
        let headers = frames.iter().map(|bytes| frame::parse(bytes).unwrap().0);
        headers
            .filter(|frame| (frame.dlci, frame.frame_type) == (dlci, frame_type))
            .count()
    }

    #[test]
    fn what_finds_no_room_leaves_later() {
        let now = Instant::ZERO;
        let (mut a, mut b) = connected_with_many_credits();
        crowd(&mut a);
        let connect = |a: &mut Session| a.connect(now, handle(1), server(9));
        connect(&mut a).unwrap();
        assert_eq!(a.dlc_index(18), None);
        assert_eq!(connect(&mut a), Err(Error::UnexpectedState));
        send_all(&mut a);
        assert!(a.dlc_index(18).is_some(), "it starts by itself");
        crowd(&mut a);
        assert_eq!(connect(&mut a), Err(Error::UnexpectedState));

        // The peer opens the DLC while its DISC still waits.
        send_all(&mut a);
        let pn = pn_with_credits(18, mcc::PN_FLOW_CONTROL_RESPONSE);
        receive(&mut a, &pn_frame(pn, false));
        crowd(&mut a);
        a.close(18).unwrap();
        let ua = control_frame(18, false, frame::control(FrameType::Ua, true));
        receive(&mut a, &ua);
        assert_eq!(count_sent(&mut a, 18, FrameType::Disc), 1);
        assert_eq!(a.dlc_index(18), None);

        // The timer does not send a second DISC while the first one waits.
        crowd(&mut a);
        a.close(6).unwrap();
        a.handle_timeout(a.next_deadline().unwrap());
        assert_eq!(count_sent(&mut a, 6, FrameType::Disc), 1);
        a.handle_timeout(a.next_deadline().unwrap());
        assert_eq!(count_sent(&mut a, 6, FrameType::Disc), 1);

        b.config.auto_accept = false;
        b.listen(now, handle(1), server(4)).unwrap();
        let pn = pn_with_credits(8, mcc::PN_FLOW_CONTROL_COMMAND);
        receive(&mut b, &pn_frame(pn, true));
        crowd(&mut b);
        b.reject(now, 8).unwrap();
        assert_eq!(count_sent(&mut b, 8, FrameType::Dm), 1);

        crowd(&mut b);
        b.disconnect(now).unwrap();
        assert_eq!(count_sent(&mut b, 0, FrameType::Disc), 1);
    }

    #[test]
    fn a_channel_opens_once_its_event_has_room() {
        let (_, mut b) = connected_with_many_credits();
        b.config.auto_accept = false;
        b.listen(Instant::ZERO, handle(1), server(4)).unwrap();
        let sabm = control_frame(8, true, frame::control(FrameType::Sabm, true));
        receive(&mut b, &sabm);
        while !b.events.is_full() {
            receive(&mut b, &uih_frame(6, true, b"data"));
        }
        b.accept(Instant::ZERO, 8).unwrap();
        assert_eq!(count_sent(&mut b, 8, FrameType::Ua), 0);
        let mut opened = std::vec::Vec::new();
        collect(&mut b, &mut opened, &mut 0);
        assert_eq!(
            (count_sent(&mut b, 8, FrameType::Ua), opened),
            (1, [8].into())
        );
    }

    #[test]
    fn a_connect_without_room_changes_nothing() {
        let mut a = Session::new(config()).unwrap();
        let mut rejected = 0;
        while a.queue_reject(channel(0x40), ConnectionResult::PsmNotSupported) == Ok(()) {
            rejected += 1;
        }
        let connect = |a: &mut Session| a.connect(Instant::ZERO, handle(1), server(3));
        assert_eq!(connect(&mut a), Err(Error::WouldBlock));
        for _ in 0..rejected {
            a.poll_action().unwrap();
        }
        connect(&mut a).unwrap();
        assert!(matches!(a.poll_action(), Some(L2capAction::Connect { .. })));
    }

    /// Takes the events of `session` and returns the DLCIs that closed.
    fn closed(session: &mut Session) -> std::vec::Vec<u8> {
        let mut dlcis = std::vec::Vec::new();
        for _ in 0..100 {
            match session.poll_event() {
                Some(RfcommEvent::Closed { dlci, .. }) => dlcis.push(dlci),
                Some(_) => {}
                None => return dlcis,
            }
        }
        panic!("the events do not end");
    }

    #[test]
    fn a_command_behind_the_end_of_the_multiplexer_is_dropped() {
        let sabm = control_frame(8, true, frame::control(FrameType::Sabm, true));
        let pn = pn_frame(pn_with_credits(8, mcc::PN_FLOW_CONTROL_COMMAND), true);
        for (auto_accept, command) in [(true, &sabm), (false, &sabm), (false, &pn)] {
            let (_, mut b) = connected_with_many_credits();
            b.config.auto_accept = auto_accept;
            b.listen(Instant::ZERO, handle(1), server(4)).unwrap();
            // The DISC of the peer waits for room, and the command follows it.
            crowd(&mut b);
            let disc = control_frame(0, true, frame::control(FrameType::Disc, true));
            receive(&mut b, &disc);
            assert!(b.cid.is_some());
            b.poll_action().unwrap();
            b.poll_action().unwrap();
            receive(&mut b, command);
            assert!(b.cid.is_none());
            assert_eq!(b.accept(Instant::ZERO, 8), Err(Error::NotFound));
            assert_eq!(closed(&mut b), [0, 6]);
            assert!(b.dlcs.is_empty());
        }
    }

    #[test]
    fn a_connect_that_waits_counts_as_a_dlc_and_can_be_closed() {
        let now = Instant::ZERO;
        let (mut a, _) = connected_with_many_credits();
        crowd(&mut a);
        // DLCI 6 is open, so seven more fit.
        for server_channel in 4..11 {
            a.connect(now, handle(1), server(server_channel)).unwrap();
        }
        let one_more = a.connect(now, handle(1), server(11));
        assert_eq!(one_more, Err(Error::NoResources));

        a.close(8).unwrap();
        assert_eq!(closed(&mut a), [8]);
        assert_eq!(a.close(8), Err(Error::NotFound));
        send_all(&mut a);
        assert!(a.dlc_index(8).is_none() && a.dlc_index(10).is_some());
    }

    #[test]
    fn the_peer_cannot_take_the_dlc_of_a_connect_that_waits() {
        let now = Instant::ZERO;
        let (mut a, mut b) = sessions(config());
        a.listen(now, handle(1), server(4)).unwrap();
        b.listen(now, handle(1), server(3)).unwrap();
        a.connect(now, handle(1), server(3)).unwrap();
        open_l2cap(&mut a, &mut b);
        settle(&mut a, &mut b);
        crowd(&mut a);
        for server_channel in 5..12 {
            a.connect(now, handle(1), server(server_channel)).unwrap();
        }
        // A frame has left, and the peer is faster than `L2capTxReady`.
        a.poll_action().unwrap();
        let sabm = control_frame(9, false, frame::control(FrameType::Sabm, true));
        receive(&mut a, &sabm);
        assert_eq!(count_sent(&mut a, 9, FrameType::Dm), 1);
        assert!((5..12).all(|server_channel| a.dlc_index(2 * server_channel).is_some()));
    }

    #[test]
    fn an_accepted_channel_opens_while_data_keeps_the_events_full() {
        let (_, mut b) = connected_with_many_credits();
        b.config.auto_accept = false;
        b.listen(Instant::ZERO, handle(1), server(4)).unwrap();
        let sabm = control_frame(8, true, frame::control(FrameType::Sabm, true));
        receive(&mut b, &sabm);
        while !b.events.is_full() {
            receive(&mut b, &uih_frame(6, true, b"data"));
        }
        b.accept(Instant::ZERO, 8).unwrap();
        // The application takes one event for each frame that arrives.
        let mut opened = false;
        for _ in 0..60 {
            receive(&mut b, &uih_frame(6, true, b"data"));
            let event = b.poll_event();
            opened |= matches!(event, Some(RfcommEvent::ChannelOpened { dlci: 8, .. }));
        }
        assert!(opened);
    }

    #[test]
    fn an_answer_that_waits_for_room_does_not_stop_two_event_places() {
        let now = Instant::ZERO;
        let mut session = RfcommSession::<8, 256, 512, 2>::new(RfcommConfig {
            auto_accept: false,
            ..config()
        })
        .unwrap();
        let feed = |session: &mut RfcommSession<8, 256, 512, 2>, data: &[u8]| {
            let event = Event::L2capData {
                handle: handle(1),
                cid: channel(0x40),
                data,
            };
            session.handle_core_event(now, &event).unwrap();
        };
        open_inbound_mux(&mut session, handle(1), channel(0x40));
        session.listen(now, handle(1), server(4)).unwrap();
        for dlci in [6, 8] {
            feed(
                &mut session,
                &control_frame(dlci, true, frame::control(FrameType::Sabm, true)),
            );
            while session.poll_event().is_some() {}
        }
        session.accept(now, 6).unwrap();
        drain_actions(&mut session);
        while session.poll_event().is_some() {}

        // Refused channels fill the action queue, so the answer has to wait.
        for raw in 0..16 {
            let request = Event::L2capChannelRequest {
                handle: handle(1),
                cid: channel(0x50 + raw),
                psm: frame::PSM,
            };
            let _ = session.handle_core_event(now, &request);
        }
        session.accept(now, 8).unwrap();
        drain_actions(&mut session);
        let mut opened = false;
        for _ in 0..4 {
            feed(&mut session, &uih_frame(6, true, b"data"));
            for _ in 0..4 {
                let event = session.poll_event();
                opened |= matches!(event, Some(RfcommEvent::ChannelOpened { dlci: 8, .. }));
            }
        }
        assert!(opened);
    }

    #[test]
    fn a_disc_does_not_wait_for_room_in_the_events() {
        let (_, mut b) = connected_with_many_credits();
        while !b.events.is_full() {
            receive(&mut b, &uih_frame(6, true, b"data"));
        }
        b.close(6).unwrap();
        assert_eq!(count_sent(&mut b, 6, FrameType::Disc), 1);
    }

    #[test]
    fn status_commands_do_not_hold_back_data_next_to_a_stream() {
        for already_sent in 0..20 {
            let (mut a, mut b) = connected(RfcommConfig {
                max_frame_size: 200,
                ..config()
            });
            b.dlcs[0].tx_credits = 255;
            stream(&mut b, &mut a, already_sent);
            fill(&mut b);

            // The peer reports its signals and uses all of its credits. That
            // is more data than the receive backlog holds.
            for _ in 0..3 {
                receive(&mut b, &msc_command(6, mcc::DEFAULT_V24));
            }
            a.send(6, &[0; 7 * 200]).unwrap();
            carry(&mut a, &mut b);
            let mut received = 0;
            collect(&mut b, &mut std::vec::Vec::new(), &mut received);
            assert_eq!(received, 7 * 200, "after {already_sent}");
        }
    }

    #[test]
    fn the_backlog_holds_what_one_dlc_may_send() {
        let (mut a, mut b) = connected(config());
        // The application of `b` reads nothing until the credits run out.
        let mut sent = 0;
        while a.tx_is_empty(6) {
            a.send(6, &[0; 127]).unwrap();
            sent += 127;
            carry(&mut a, &mut b);
            carry(&mut b, &mut a);
        }
        assert_eq!(settle(&mut a, &mut b).1, sent);
    }

    #[test]
    fn an_opening_channel_does_not_hold_back_data_next_to_a_stream() {
        for already_sent in 9..20 {
            let (mut a, mut b) = connected(RfcommConfig {
                max_frame_size: 200,
                ..config()
            });
            b.dlcs[0].tx_credits = 255;
            b.listen(Instant::ZERO, handle(1), server(4)).unwrap();
            fill(&mut b);
            let pn = pn_with_credits(8, mcc::PN_FLOW_CONTROL_COMMAND);
            receive(&mut b, &pn_frame(pn, true));
            // The PN response leaves behind the data that was queued before it.
            stream(&mut b, &mut a, already_sent);
            fill(&mut b);

            // The answers to the peer fit, so its data does not have to wait.
            receive(&mut b, &msc_command(6, mcc::DEFAULT_V24));
            let sabm = control_frame(8, true, frame::control(FrameType::Sabm, true));
            receive(&mut b, &sabm);
            a.send(6, &[0; 7 * 200]).unwrap();
            carry(&mut a, &mut b);
            let (mut opened, mut received) = (std::vec::Vec::new(), 0);
            collect(&mut b, &mut opened, &mut received);
            assert_eq!((opened, received), (std::vec![8], 7 * 200));
        }
    }

    #[test]
    fn a_peer_without_credits_can_stop_a_stream() {
        let (_, mut b) = connected_with_many_credits();
        b.close(6).unwrap();
        receive(
            &mut b,
            &control_frame(6, false, frame::control(FrameType::Ua, true)),
        );
        // Without a PN command the channel opens without credits.
        receive(
            &mut b,
            &control_frame(6, true, frame::control(FrameType::Sabm, true)),
        );
        fill(&mut b);
        receive(&mut b, &msc_command(6, mcc::DEFAULT_V24 | mcc::V24_FC));
        let mut data_frames = 0;
        while b.has_action() {
            fill(&mut b);
            data_frames += usize::from(frame::parse(&send_one(&mut b)).unwrap().0.dlci == 6);
            assert!(data_frames < 20, "the stream goes on");
        }
        receive(&mut b, &msc_command(6, mcc::DEFAULT_V24));
        assert!(b.has_action(), "the stream does not resume");
    }

    #[test]
    fn a_late_pn_command_is_answered_before_anything_else() {
        let (_, mut b) = connected(config());
        b.listen(Instant::ZERO, handle(1), server(4)).unwrap();
        // The peer opens the DLC without PN and stops it while data waits.
        let sabm = control_frame(8, true, frame::control(FrameType::Sabm, true));
        receive(&mut b, &sabm);
        receive(&mut b, &msc_command(8, mcc::DEFAULT_V24 | mcc::V24_FC));
        b.send(8, b"waiting").unwrap();
        send_all(&mut b);

        let pn = pn_with_credits(8, mcc::PN_FLOW_CONTROL_COMMAND);
        receive(&mut b, &pn_frame(pn, true));
        let frames = send_all(&mut b);
        // The peer can read credits only after the response has told it so.
        let response = frame::parse(&frames[0]).unwrap().0;
        assert_eq!(response.dlci, frame::CONTROL_DLCI);
        assert_eq!(credits_after(0, &frames[..1], 8), 7);
        assert_eq!(frame::parse(&frames[1]).unwrap().0.info, b"waiting");
        assert_eq!(frames.len(), 2);
    }

    #[test]
    fn a_late_pn_response_leaves_the_peer_the_credits_it_has() {
        for used_before in 0..=7 {
            let (mut a, _) = connected(config());
            a.connect(Instant::ZERO, handle(1), server(4)).unwrap();
            let mut held = credits_after(0, &send_all(&mut a), 8);
            let mut received = 0;
            let mut send = |a: &mut Session, count: u16| {
                for _ in 0..count {
                    receive(a, &uih_frame(8, false, b"data"));
                    collect(a, &mut std::vec::Vec::new(), &mut received);
                }
                received
            };
            // The peer opens the DLC first and answers our PN command
            // afterwards. Its data can come in between.
            let sabm = control_frame(8, false, frame::control(FrameType::Sabm, true));
            receive(&mut a, &sabm);
            send_all(&mut a);
            send(&mut a, used_before);
            held -= used_before;
            let pn = pn_with_credits(8, mcc::PN_FLOW_CONTROL_RESPONSE);
            receive(&mut a, &pn_frame(pn, false));

            // It may use all of its credits at once, and it always has some.
            held = credits_after(held, &send_all(&mut a), 8);
            assert!(held > 3, "{held} left after {used_before}");
            let total = 4 * usize::from(used_before + held);
            assert_eq!(send(&mut a, held), total);
        }
    }

    #[test]
    fn a_grant_does_not_wait_for_a_modem_status_answer() {
        let (mut a, mut b) = connected(config());
        fill(&mut b);
        receive(&mut b, &msc_command(6, mcc::DEFAULT_V24));
        a.send(6, &[0; 4 * 127]).unwrap();
        for _ in 0..4 {
            receive(&mut b, &send_one(&mut a));
        }
        let next = send_one(&mut b);
        assert_eq!(frame::parse(&next).unwrap().0.credit, Some(4));
    }

    #[test]
    fn a_dlc_that_negotiates_again_does_not_run_out_of_credits() {
        let (mut a, mut b) = connected(config());
        // Four frames make a grant due, and the peer sends PN before it left.
        a.send(6, &[0; 4 * 127]).unwrap();
        carry(&mut a, &mut b);
        let pn = pn_with_credits(6, mcc::PN_FLOW_CONTROL_COMMAND);
        receive(&mut b, &pn_frame(pn, true));

        let held = credits_after(3, &send_all(&mut b), 6);
        assert_eq!(held, b.dlcs[0].rx_credits);
    }
}
