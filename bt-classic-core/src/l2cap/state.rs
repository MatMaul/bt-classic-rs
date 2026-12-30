//! The bounded L2CAP state machine.
//!
//! One [`L2capState`] is owned by the stack. It contains the channel table, the
//! PSM registry, and per-connection signaling and reassembly state. All buffers
//! are fixed-size; no allocation is required.

use bt_core::{debug, info, warn};

use bt_core::collections::{Deque, Vec};

use super::{
    ChannelDirection, ChannelId, ChannelInfo, ChannelState, ConnectionResult, DEFAULT_MTU,
    ErtmParams, L2capChannelParams, L2capMode, L2capModeMask, MIN_DYNAMIC_CID, MIN_MTU, OwnerId,
    Psm, PsmPolicy, RX_OVERRUN_LIMIT, ReliabilityCounters, SIGNALING_CID, SegmentedParams,
    is_finite_flush_timeout,
};
use super::{
    reliability, reliability::RxResult, reliability::SegmentedChannel, reliability::TimeoutOutcome,
    reliability::TxFrame,
};
use super::{
    signal, signal::Command, signal::CommandIter, signal::MAX_CONFIG_OPTIONS,
    signal::MAX_CONFIG_RESPONSE_OPTIONS, signal::MAX_CONFIGURE_RESPONSE_OPTION_FRAGMENT,
    signal::MAX_PDU, signal::code, signal::config_result, signal::extended_features,
    signal::info_result, signal::info_type, signal::option,
};
use crate::{gap::SecurityRequirements, gap::SecurityState};
use bt_core::addr::ConnHandle;
use bt_core::error::Error;
use bt_core::time::{Duration, Instant};
use bt_core::wire::Reader;
use bt_core::{hci::PbFlag, hci::Status};

mod api;
mod configuration;
mod lifecycle;
mod rx;
mod signaling;
mod timers;
mod tx;

/// Maximum number of registered PSMs.
pub(crate) const MAX_PSMS: usize = 8;

/// Maximum number of signaling PDUs waiting to be sent per connection.
///
/// A legal C-frame can carry up to `MTU_sig / 4` minimum-size commands and each
/// command is answered by at least one PDU (§4, §4.1). One further slot is
/// reserved for the single outstanding local request, which shares this queue,
/// so a full inbound C-frame can always be answered while that request waits.
const MAX_SIGNALING_TX: usize = MAX_PDU / 4 + 1;

/// Bytes of inbound commands retained when the signaling TX queue is full.
///
/// The queue above already holds one full C-frame's responses. This buffer keeps
/// the tail of a frame that still does not fit plus the next frame that arrives
/// before the ACL TX path frees a slot, so commands are processed as room frees
/// instead of being dropped.
const MAX_DEFERRED_SIGNALING: usize = 2 * MAX_PDU;

/// Number of recent inbound request/response pairs retained per connection for
/// duplicate-response replay (§4).
const DUPLICATE_RESPONSE_DEPTH: usize = 4;

/// The most signaling PDUs one inbound command can emit.
///
/// A command is answered with a response and may also complete a connection, a
/// mode switch, or a disconnection that queues one replacement request *and*
/// answers a sibling's deferred Configure Response.
const SIGNALING_PDUS_PER_COMMAND: usize = 3;

/// Maximum number of application events produced by one operation.
pub(crate) const MAX_EFFECTS: usize = 16;

/// Minimum initial RTX value (Vol 3 Part A §6.2.1).
const MIN_RTX: Duration = Duration::from_secs(1);

/// Maximum initial RTX value (Vol 3 Part A §6.2.1).
const MAX_RTX: Duration = Duration::from_secs(60);

/// Minimum initial ERTX value (Vol 3 Part A §6.2.2).
const MIN_ERTX: Duration = Duration::from_secs(60);

/// Maximum initial ERTX value, and the maximum hold before termination
/// (Vol 3 Part A §6.2.2).
const MAX_ERTX: Duration = Duration::from_secs(300);

/// Maximum lifetime of a channel's configuration process (Vol 3 Part A
/// §7.1.4).
///
/// This bounds the whole exchange, not one signaling transaction: retries,
/// mode switches, fragmented responses, and Pending/ERTX holds all count
/// against the same window.
const MAX_CONFIGURATION: Duration = Duration::from_secs(120);

/// An L2CAP state transition reported to the stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum L2capEvent {
    ChannelRequest {
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        owner: OwnerId,
    },
    ChannelOpened {
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        mtu: u16,
        direction: ChannelDirection,
        owner: OwnerId,
    },
    Data {
        handle: ConnHandle,
        cid: ChannelId,
        owner: OwnerId,
    },
    ChannelClosed {
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        direction: ChannelDirection,
        reason: Status,
        owner: OwnerId,
    },
    TxReady {
        cid: ChannelId,
        owner: OwnerId,
    },
    RxOverrun {
        handle: ConnHandle,
        cid: Option<ChannelId>,
        owner: OwnerId,
    },
    /// A reliable Basic-mode channel discarded a PDU whose length did not
    /// match its L2CAP header and is now known to have lost data (Vol 3 Part A
    /// §7.2.2).
    ChannelUnreliable {
        handle: ConnHandle,
        cid: ChannelId,
        owner: OwnerId,
    },
    FlushOutcome {
        handle: ConnHandle,
        cid: ChannelId,
        first_seq: u8,
        last_seq: u8,
        owner: OwnerId,
    },
    /// An acceptable Configure Request arrived on an OPEN channel and started a
    /// reconfiguration (Vol 3 Part A §6.1.5 Table 6.7).
    ///
    /// Any SDU already accepted has completed before this event. New SDUs are
    /// refused until [`L2capEvent::Reconfigured`] reports the outcome.
    Reconfiguring {
        handle: ConnHandle,
        cid: ChannelId,
        /// Peer receive MTU declared by the reconfiguration request.
        mtu: u16,
        owner: OwnerId,
    },
    /// A reconfiguration completed and the channel is OPEN again with the
    /// negotiated parameters.
    Reconfigured {
        handle: ConnHandle,
        cid: ChannelId,
        /// Peer receive MTU declared by the reconfiguration exchange.
        mtu: u16,
        owner: OwnerId,
    },
    SecurityRequired {
        handle: ConnHandle,
        psm: u16,
        requirements: SecurityRequirements,
        owner: OwnerId,
    },
}

/// Bounded collection of effects produced by a state transition.
pub(crate) type Effects = Vec<L2capEvent, MAX_EFFECTS>;

fn emit(effects: &mut Effects, event: L2capEvent) {
    // Overflow only happens with an unusually large signaling PDU. Dropping
    // the notification does not corrupt protocol state.
    let _ = effects.push(event);
}

/// Appends the events produced by a helper to the caller's effect list.
fn merge_effects(into: &mut Effects, from: Effects) {
    for event in from {
        let _ = into.push(event);
    }
}

/// Metadata returned when a fragment has been written to the caller's buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct L2capTx {
    pub handle: ConnHandle,
    pub pb: PbFlag,
    pub len: usize,
    pub completed: Option<ChannelId>,
}

/// A registered PSM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PsmEntry {
    psm: u16,
    policy: PsmPolicy,
    owner: OwnerId,
    reserved: bool,
}

/// The transaction kind of an outstanding outbound signaling request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PendingKind {
    Connect(usize),
    Configure(usize),
    Disconnect(usize),
    /// An Extended Feature Mask query issued before an ERTM Configure Request
    /// (§5.4, §4.11). It carries the channel whose configuration is waiting for
    /// the answer so its RTX deadline bounds the wait.
    Information(usize),
}

impl PendingKind {
    const fn channel(self) -> usize {
        match self {
            Self::Connect(index)
            | Self::Configure(index)
            | Self::Disconnect(index)
            | Self::Information(index) => index,
        }
    }
}

/// One outstanding outbound signaling request per connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingRequest {
    identifier: u8,
    kind: PendingKind,
    /// Whether a non-final `Pending` response has already been received for
    /// this request. Further Pending responses are duplicates and are silently
    /// discarded (§4, §6.2.2).
    pending_response_received: bool,
}

/// A signaling PDU waiting for ACL credit.
struct SignalPdu {
    data: Vec<u8, MAX_PDU>,
    /// The channel that owns an outbound request, if any. Responses have no
    /// owner and are never discarded when a channel closes.
    channel: Option<usize>,
}

/// The source of the PDU currently being fragmented for a connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TxSource {
    Signal,
    Channel(usize),
    Segmented { index: usize, frame: TxFrame },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TxActive {
    source: TxSource,
    offset: usize,
}

/// Where the payload of the PDU being reassembled belongs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RxTarget {
    None,
    Signaling,
    Channel(usize),
    Segmented(usize),
    /// An oversized signaling C-frame. Only its first command header is kept,
    /// to answer with a single Command Reject.
    OversizeSignaling,
    Discard,
}

/// Incremental L2CAP PDU reassembly state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RxPdu {
    active: bool,
    header: [u8; signal::HEADER_LEN],
    header_len: usize,
    expected: usize,
    received: usize,
    cid: u16,
    target: RxTarget,
    /// Streaming scanner for an oversized signaling C-frame. It walks the
    /// command headers, skipping response payloads, to find the first request
    /// command whose identifier the single Command Reject must match (§4.1).
    oversize_header: [u8; signal::HEADER_LEN],
    oversize_header_len: usize,
    /// Remaining payload bytes of a response command being skipped.
    oversize_skip: usize,
    /// Identifier of the first request command, if one was found.
    oversize_request_id: Option<u8>,
    /// Set once the first request command has been found.
    oversize_done: bool,
}

impl RxPdu {
    const fn new() -> Self {
        Self {
            active: false,
            header: [0; signal::HEADER_LEN],
            header_len: 0,
            expected: 0,
            received: 0,
            cid: 0,
            target: RxTarget::None,
            oversize_header: [0; signal::HEADER_LEN],
            oversize_header_len: 0,
            oversize_skip: 0,
            oversize_request_id: None,
            oversize_done: false,
        }
    }

    fn start(&mut self) {
        self.active = true;
        self.header_len = 0;
        self.expected = 0;
        self.received = 0;
        self.cid = 0;
        self.target = RxTarget::None;
        self.oversize_header_len = 0;
        self.oversize_skip = 0;
        self.oversize_request_id = None;
        self.oversize_done = false;
    }

    fn reset(&mut self) {
        self.active = false;
        self.header_len = 0;
        self.expected = 0;
        self.received = 0;
        self.cid = 0;
        self.target = RxTarget::None;
        self.oversize_header_len = 0;
        self.oversize_skip = 0;
        self.oversize_request_id = None;
        self.oversize_done = false;
    }

    /// Scans discarded oversized-signaling payload bytes for command headers.
    ///
    /// Responses are skipped using their Length field; the first complete
    /// request command header supplies the Command Reject identifier (§4.1).
    /// A request with identifier 0 is invalid and is not answered.
    fn scan_oversize(&mut self, mut bytes: &[u8]) {
        while !self.oversize_done && !bytes.is_empty() {
            if self.oversize_skip > 0 {
                let take = self.oversize_skip.min(bytes.len());
                self.oversize_skip -= take;
                bytes = &bytes[take..];
                continue;
            }
            let room = signal::HEADER_LEN - self.oversize_header_len;
            let take = room.min(bytes.len());
            let start = self.oversize_header_len;
            self.oversize_header[start..start + take].copy_from_slice(&bytes[..take]);
            self.oversize_header_len += take;
            bytes = &bytes[take..];
            if self.oversize_header_len < signal::HEADER_LEN {
                break;
            }
            let header = self.oversize_header;
            self.oversize_header_len = 0;
            if !signal::is_response(header[0]) {
                self.oversize_done = true;
                if header[1] != 0 {
                    self.oversize_request_id = Some(header[1]);
                }
                break;
            }
            self.oversize_skip = usize::from(u16::from_le_bytes([header[2], header[3]]));
        }
    }
}

/// A recent inbound request answered on a connection's signaling channel,
/// retained so a retransmission is answered with the same response.
///
/// Vol 3 Part A §4 recommends answering a duplicate request with a duplicate
/// response. A small ring is kept because requests may be interleaved (for
/// example a Disconnection Request followed by another request before the peer
/// retransmits it); the request payload is stored so a new request that reuses
/// the identifier is not mistaken for a retransmission.
#[derive(Clone, Copy)]
struct AnsweredRequest {
    identifier: u8,
    request_code: u8,
    request_len: u8,
    request: [u8; MAX_PDU],
    response_len: u8,
    response: [u8; MAX_PDU],
    has_response: bool,
}

impl AnsweredRequest {
    /// Captures `command` as a request awaiting its response.
    fn request(command: Command<'_>) -> Option<Self> {
        if command.data.len() > MAX_PDU {
            return None;
        }
        let mut request = [0u8; MAX_PDU];
        request[..command.data.len()].copy_from_slice(command.data);
        Some(Self {
            identifier: command.identifier,
            request_code: command.code,
            request_len: command.data.len() as u8,
            request,
            response_len: 0,
            response: [0u8; MAX_PDU],
            has_response: false,
        })
    }

    /// Whether `command` is a retransmission of this request.
    fn matches(&self, command: Command<'_>) -> bool {
        self.has_response
            && self.identifier == command.identifier
            && self.request_code == command.code
            && self.request_len as usize == command.data.len()
            && &self.request[..self.request_len as usize] == command.data
    }

    /// Records the response sent for this request, once.
    fn record_response(&mut self, code: u8, pdu: &[u8]) {
        if self.has_response || pdu.len() > MAX_PDU || !self.expects(code) {
            return;
        }
        self.response_len = pdu.len() as u8;
        self.response[..pdu.len()].copy_from_slice(pdu);
        self.has_response = true;
    }

    /// Whether `code` can answer this request.
    fn expects(&self, code: u8) -> bool {
        code == response_code(self.request_code) || code == signal::code::COMMAND_REJECT
    }
}

/// The response code defined for a request code, or `COMMAND_REJECT` for a
/// request the signaling channel does not implement.
const fn response_code(request_code: u8) -> u8 {
    match request_code {
        code::CONNECTION_REQUEST => code::CONNECTION_RESPONSE,
        code::CONFIGURE_REQUEST => code::CONFIGURE_RESPONSE,
        code::DISCONNECTION_REQUEST => code::DISCONNECTION_RESPONSE,
        code::ECHO_REQUEST => code::ECHO_RESPONSE,
        code::INFORMATION_REQUEST => code::INFORMATION_RESPONSE,
        _ => code::COMMAND_REJECT,
    }
}

/// Per-connection L2CAP state.
struct ConnectionState<const L2CAP_MTU: usize> {
    handle: ConnHandle,
    security: SecurityState,
    next_identifier: u8,
    pending: Option<PendingRequest>,
    /// The peer's Extended Feature Mask, once an Information Response (or a
    /// Query rejection) has told us what it supports.
    ///
    /// `None` means the mask is not known yet; an ERTM Configure Request is
    /// then withheld until it is queried (§5.4). `Some(0)` means the peer did
    /// not advertise any feature (or did not answer), so only Basic mode may be
    /// offered.
    peer_features: Option<u32>,
    signal_rx: Vec<u8, MAX_PDU>,
    signal_tx: Deque<SignalPdu, MAX_SIGNALING_TX>,
    /// Commands from a C-frame that could not be answered yet because the TX
    /// queue was full. They are processed, in order, as slots free.
    deferred_signaling: Vec<u8, MAX_DEFERRED_SIGNALING>,
    /// The recent inbound requests answered on this signaling channel, for §4
    /// duplicate-response replay. Oldest first.
    recent_requests: Deque<AnsweredRequest, DUPLICATE_RESPONSE_DEPTH>,
    tx_active: Option<TxActive>,
    rx: RxPdu,
    /// Staged information payload of the segmented PDU currently being
    /// reassembled. It is committed to the channel receive buffer only after
    /// the FCS and all receive checks succeed (§3.3.7 steps 2-4).
    rx_stage: Vec<u8, L2CAP_MTU>,
}

impl<const L2CAP_MTU: usize> ConnectionState<L2CAP_MTU> {
    fn new(handle: ConnHandle) -> Self {
        Self {
            handle,
            security: SecurityState::NONE,
            next_identifier: 1,
            pending: None,
            peer_features: None,
            signal_rx: Vec::new(),
            signal_tx: Deque::new(),
            deferred_signaling: Vec::new(),
            recent_requests: Deque::new(),
            tx_active: None,
            rx: RxPdu::new(),
            rx_stage: Vec::new(),
        }
    }

    fn allocate_identifier(&mut self) -> u8 {
        let identifier = self.next_identifier;
        self.next_identifier = if identifier == u8::MAX {
            1
        } else {
            identifier + 1
        };
        identifier
    }

    /// Records a newly received request so its eventual response can be
    /// replayed if the peer retransmits it.
    fn record_request(&mut self, command: Command<'_>) {
        let Some(entry) = AnsweredRequest::request(command) else {
            return;
        };
        if self.recent_requests.is_full() {
            let _ = self.recent_requests.pop_front();
        }
        let _ = self.recent_requests.push_back(entry);
    }

    /// Returns the retained entry when `command` retransmits a recent request.
    fn duplicate_response(&self, command: Command<'_>) -> Option<AnsweredRequest> {
        self.recent_requests
            .iter()
            .find(|entry| entry.matches(command))
            .copied()
    }

    /// Records the response sent for one of the retained requests.
    fn record_response(&mut self, identifier: u8, code: u8, pdu: &[u8]) {
        for index in (0..self.recent_requests.len()).rev() {
            let Some(entry) = self.recent_requests.get_mut(index) else {
                continue;
            };
            if entry.identifier == identifier && !entry.has_response && entry.expects(code) {
                entry.record_response(code, pdu);
                break;
            }
        }
    }
}

/// A received Configure Request's parsed-for-dispatch fields.
///
/// It is used directly for a request processed immediately and retained in
/// `Channel::pending_reconfig` while an OPEN channel completes its outgoing SDU
/// (Vol 3 Part A §6.1.5 Table 6.7 requires that completion before a
/// reconfiguration is entered).
struct ReceivedConfigureRequest {
    identifier: u8,
    response_flags: u16,
    options: Vec<u8, MAX_CONFIG_OPTIONS>,
}

/// A connection-oriented L2CAP channel.
struct Channel<const L2CAP_MTU: usize> {
    handle: ConnHandle,
    local_cid: u16,
    remote_cid: Option<u16>,
    psm: u16,
    owner: OwnerId,
    direction: ChannelDirection,
    state: ChannelState,
    mode: L2capMode,
    params: L2capChannelParams,
    accept_modes: L2capModeMask,
    local_mtu: u16,
    remote_mtu: Option<u16>,
    /// Set after a reliable Basic-mode channel discarded a length-inconsistent
    /// PDU (§7.2.2).
    unreliable: bool,
    remote_mode: Option<L2capMode>,
    remote_segmented: Option<SegmentedParams>,
    remote_ertm: Option<ErtmParams>,
    segmented: Option<SegmentedChannel>,
    rx_buf: Vec<u8, L2CAP_MTU>,
    rx_ready: bool,
    /// Consecutive complete SDUs dropped because `rx_ready` was still set.
    ///
    /// Reset when the application consumes the buffered SDU. Reaching
    /// [`RX_OVERRUN_LIMIT`] closes the channel.
    rx_overruns: u8,
    tx_buf: Vec<u8, L2CAP_MTU>,
    tx_pending: bool,
    local_cfg_sent: bool,
    local_cfg_rsp_received: bool,
    /// Whether the local configuration was already retried in the other mode
    /// after the peer rejected it.
    local_cfg_retried: bool,
    /// When the current configuration process started, for the 120 s overall
    /// bound in Vol 3 Part A §7.1.4.
    ///
    /// It is set whenever the channel enters CONFIG and cleared when it opens;
    /// every configuration deadline is capped to `config_start + 120 s`.
    config_start: Option<Instant>,
    /// The local Configure Request was superseded by a state-1 downgrade to
    /// Basic mode while it was still outstanding.
    ///
    /// Its eventual response describes the mode this channel no longer uses, so
    /// it is ignored and a replacement request is sent in the current mode.
    local_cfg_superseded: bool,
    /// A Configure Request received on an OPEN channel while its outgoing SDU
    /// was still in flight (Vol 3 Part A §6.1.5 Table 6.7).
    pending_reconfig: Option<ReceivedConfigureRequest>,
    /// The channel rejected the peer's lower-precedence mode and proposed its
    /// own in a negative Configure Response (§5.4 state-1 part two).
    ///
    /// A further Configure Request that still lacks the local desired mode, or
    /// a negative Configure Response, disconnects the channel.
    mode_conflict_rejected: bool,
    /// Remaining option bytes of a fragmented negative Configure Response.
    ///
    /// §4.5 allows a Configure Response to set the Continuation flag and send
    /// the rest of its complete options in later responses, collected by
    /// null-option Configure Requests.
    config_response_tail: Vec<u8, MAX_CONFIG_RESPONSE_OPTIONS>,
    /// The Result code repeated in each fragment of `config_response_tail`.
    config_response_tail_result: u16,
    /// Configuration option bytes received from the peer that are not yet
    /// complete: fragments whose Continuation flag (C) was set. They are joined
    /// with later fragments and parsed as a whole once C=0 arrives (§4.4). The
    /// join is bounded by [`MAX_CONFIG_OPTIONS`], not by `MTU_sig`, because a
    /// fragmented list may legitimately exceed one signaling frame.
    remote_cfg_options: Vec<u8, MAX_CONFIG_OPTIONS>,
    /// Configuration option bytes received from the peer in Configure Responses
    /// whose Continuation flag (C) was set, joined until the final C=0 response
    /// (§4.5). Bounded by [`MAX_CONFIG_OPTIONS`] for the same reason.
    local_cfg_rsp_options: Vec<u8, MAX_CONFIG_OPTIONS>,
    /// The first non-success result seen in a fragmented Configure Response, so
    /// the result of the transaction is failure if any fragment failed (§4.4).
    local_cfg_rsp_result: u16,
    remote_cfg_received: bool,
    remote_cfg_rsp_sent: bool,
    /// The channel is being re-opened through CONFIG after a peer-initiated
    /// reconfiguration from OPEN (Vol 3 Part A §6.1.5 Table 6.7). Its next
    /// CONFIG→OPEN transition reports [`L2capEvent::Reconfigured`] instead of
    /// a second [`L2capEvent::ChannelOpened`].
    reconfiguring: bool,
    /// Local receive MTU in force when an OPEN ERTM channel started a
    /// reconfiguration.
    ///
    /// Vol 3 Part A §5.1 forbids reconfiguring an ERTM channel's MTU to a
    /// smaller size, so this acts as a floor until the reconfiguration
    /// completes. `None` when the channel is not reconfiguring, or when the
    /// mode in force before the reconfiguration was Basic (the rule only
    /// applies to ERTM).
    reconfig_local_mtu_floor: Option<u16>,
    /// Previously agreed local receive MTU and flush timeout when a
    /// reconfiguration started. They let the reverse Configure Request omit
    /// options that still carry the previously agreed value (§4.4).
    reconfig_previous_local_mtu: Option<u16>,
    reconfig_previous_flush_timeout: Option<u16>,
    connect_request_id: Option<u8>,
    /// The peer's connection request was answered with `Pending` and is held
    /// while the link's `SecurityState` does not satisfy the PSM policy.
    ///
    /// Resolving it sends the final Connection Response and either starts
    /// configuration (auto-accept) or reports the request to the application.
    /// The request is bounded by the local ERTX timer and a timeout sends the
    /// owed final refusal (§4.3, §6.2.2).
    security_pending: bool,
    /// Whether the last inbound Connection Response sent for this channel was
    /// `Pending`. Since §4.3 requires a final Connection Response afterwards,
    /// every local release path must send another response when this is set.
    pending_connection_response: bool,
    /// A local disconnect could not be sent yet because another signaling
    /// transaction was outstanding. It is sent when that transaction finishes.
    disconnect_deferred: bool,
    /// The reason to report when the close follows a signaling procedure.
    ///
    /// A fatal ERTM outcome (a timer expiry or an invalid ReqSeq/TxSeq) closes
    /// the channel through the normal disconnection procedure (§8.6.5.6 and
    /// §8.6.5.9 "Close Channel"), whose completion reports `SUCCESS`; the fatal
    /// reason is kept here so `ChannelClosed` still reports why the channel was
    /// torn down.
    close_reason: Option<Status>,
    deadline: Option<Instant>,
}

impl<const L2CAP_MTU: usize> Channel<L2CAP_MTU> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        handle: ConnHandle,
        local_cid: u16,
        remote_cid: Option<u16>,
        psm: u16,
        owner: OwnerId,
        direction: ChannelDirection,
        state: ChannelState,
        params: L2capChannelParams,
        accept_modes: L2capModeMask,
        deadline: Option<Instant>,
    ) -> Self {
        Self {
            handle,
            local_cid,
            remote_cid,
            psm,
            owner,
            direction,
            state,
            mode: params.mode,
            params,
            accept_modes,
            local_mtu: params.mtu,
            remote_mtu: None,
            unreliable: false,
            remote_mode: None,
            remote_segmented: None,
            remote_ertm: None,
            segmented: None,
            rx_buf: Vec::new(),
            rx_ready: false,
            rx_overruns: 0,
            tx_buf: Vec::new(),
            tx_pending: false,
            local_cfg_sent: false,
            local_cfg_rsp_received: false,
            local_cfg_retried: false,
            config_start: None,
            local_cfg_superseded: false,
            pending_reconfig: None,
            mode_conflict_rejected: false,
            config_response_tail: Vec::new(),
            config_response_tail_result: config_result::SUCCESS,
            remote_cfg_options: Vec::new(),
            local_cfg_rsp_options: Vec::new(),
            local_cfg_rsp_result: config_result::SUCCESS,
            remote_cfg_received: false,
            remote_cfg_rsp_sent: false,
            reconfiguring: false,
            reconfig_local_mtu_floor: None,
            reconfig_previous_local_mtu: None,
            reconfig_previous_flush_timeout: None,
            connect_request_id: None,
            security_pending: false,
            pending_connection_response: false,
            disconnect_deferred: false,
            close_reason: None,
            deadline,
        }
    }

    /// Records a dropped complete SDU and returns whether the channel should be
    /// closed.
    fn record_rx_overrun(&mut self) -> bool {
        self.rx_overruns = self.rx_overruns.saturating_add(1);
        self.rx_overruns >= RX_OVERRUN_LIMIT
    }

    /// Marks the start of a configuration process and arms its first deadline.
    fn start_configuration(&mut self, now: Instant, timeout: Duration) {
        self.config_start = Some(now);
        self.set_configuration_deadline(now, timeout);
    }

    /// Arms a configuration deadline, capped so the whole process cannot
    /// outlive the §7.1.4 limit.
    fn set_configuration_deadline(&mut self, now: Instant, timeout: Duration) {
        let deadline = now.wrapping_add(timeout);
        self.deadline = Some(match self.config_start {
            Some(start) => {
                let limit = start.wrapping_add(MAX_CONFIGURATION);
                if Instant::reached(limit, deadline) {
                    deadline
                } else {
                    limit
                }
            }
            None => deadline,
        });
    }

    fn info(&self) -> ChannelInfo {
        let ertm = self.mode.is_ertm();
        let segmented = self.mode.is_segmented();
        ChannelInfo {
            handle: self.handle,
            local_cid: ChannelId::from_raw(self.local_cid),
            remote_cid: self.remote_cid,
            psm: self.psm,
            owner: self.owner,
            state: self.state,
            direction: self.direction,
            local_mtu: self.local_mtu,
            remote_mtu: self.remote_mtu,
            unreliable: self.unreliable,
            mode: self.mode,
            flush_timeout: self.params.flush_timeout,
            segmented: if segmented {
                Some(self.params.segmented)
            } else {
                None
            },
            remote_segmented: if segmented {
                self.remote_segmented
            } else {
                None
            },
            ertm: if ertm { Some(self.params.ertm) } else { None },
            remote_ertm: if ertm { self.remote_ertm } else { None },
            stalled: ertm
                && self
                    .segmented
                    .as_ref()
                    .is_some_and(SegmentedChannel::stalled),
            reliability_counters: if segmented {
                self.segmented.as_ref().map(SegmentedChannel::counters)
            } else {
                None
            },
        }
    }

    fn set_params(&mut self, params: L2capChannelParams) {
        self.mode = params.mode;
        self.local_mtu = params.mtu;
        self.params = params;
    }

    /// Whether an SDU accepted by the application still has to be transmitted
    /// (or, for ERTM, acknowledged) before the channel may enter CONFIG.
    fn has_outgoing_sdu(&self) -> bool {
        match self.segmented.as_ref() {
            Some(engine) => engine.tx_active(),
            None => self.tx_pending || !self.tx_buf.is_empty(),
        }
    }

    /// Whether this channel's PDUs must be marked non-automatically-flushable.
    ///
    /// Vol 3 Part A §7.5 requires the non-flushable Packet_Boundary_Flag for a
    /// reliable connection, and §5.2 defines a reliable channel as one with an
    /// infinite Flush Timeout (`0xFFFF`, also the default when the option is
    /// absent). Enhanced Retransmission mode recovers lost PDUs through its own
    /// ARQ, so its frames are never at the Controller's mercy. Streaming mode
    /// is the opposite: it relies on a finite flush timeout to drop late data
    /// (§8.7), so its PDUs stay flushable.
    fn is_reliable(&self) -> bool {
        if self.mode.is_streaming() {
            return false;
        }
        self.mode.is_ertm()
            || match self.params.flush_timeout {
                None | Some(u16::MAX) => true,
                Some(_) => false,
            }
    }
}

/// The L2CAP layer state owned by the stack.
pub(crate) struct L2capState<
    const MAX_CONNECTIONS: usize,
    const MAX_CHANNELS: usize,
    const L2CAP_MTU: usize,
> {
    channels: Vec<Option<Channel<L2CAP_MTU>>, MAX_CHANNELS>,
    connections: Vec<Option<ConnectionState<L2CAP_MTU>>, MAX_CONNECTIONS>,
    psms: Vec<PsmEntry, MAX_PSMS>,
    next_cid: u16,
    /// Guards the first transmission of a request (Vol 3 Part A §6.2.1).
    rtx: Duration,
    /// Guards a request the peer answered with `Pending` (Vol 3 Part A §6.2.2).
    ertx: Duration,
    protocol_errors: u32,
    removed_counters: ReliabilityCounters,
    /// Effects produced while retained inbound commands are resumed from the TX
    /// path, where the original `receive` call can no longer return them.
    deferred_effects: Effects,
}

impl<const MAX_CONNECTIONS: usize, const MAX_CHANNELS: usize, const L2CAP_MTU: usize>
    L2capState<MAX_CONNECTIONS, MAX_CHANNELS, L2CAP_MTU>
{
    /// Creates an empty L2CAP state.
    ///
    /// `rtx` guards the first transmission of a request and is clamped to
    /// 1–60 s; `ertx` guards a request answered `Pending` and is clamped to
    /// 60–300 s (Vol 3 Part A §6.2.1 and §6.2.2).
    #[must_use]
    pub(crate) fn new(rtx: Duration, ertx: Duration) -> Self {
        Self {
            channels: Vec::new(),
            connections: Vec::new(),
            psms: Vec::new(),
            next_cid: MIN_DYNAMIC_CID,
            rtx: rtx.clamp(MIN_RTX, MAX_RTX),
            ertx: ertx.clamp(MIN_ERTX, MAX_ERTX),
            protocol_errors: 0,
            removed_counters: ReliabilityCounters::default(),
            deferred_effects: Effects::new(),
        }
    }

    /// Maximum local MTU allowed by the compile-time buffer capacity.
    fn max_mtu(&self) -> u16 {
        if L2CAP_MTU > usize::from(u16::MAX) {
            u16::MAX
        } else {
            L2CAP_MTU as u16
        }
    }

    fn clamp_mtu(&self, mtu: u16) -> u16 {
        mtu.max(MIN_MTU).min(self.max_mtu())
    }

    fn valid_psm(psm: u16) -> bool {
        Psm::is_valid_raw(psm)
    }

    fn psm_policy(&self, psm: u16) -> Option<PsmPolicy> {
        self.psms
            .iter()
            .find(|entry| entry.psm == psm)
            .map(|entry| entry.policy)
    }

    /// Returns the facade that owns `psm`, or `None` when it is not registered.
    pub(crate) fn psm_registered_owner(&self, psm: u16) -> Option<OwnerId> {
        self.psms
            .iter()
            .find(|entry| entry.psm == psm)
            .map(|entry| entry.owner)
    }

    /// Returns the facade that owns `psm`.
    pub(crate) fn psm_owner(&self, psm: u16) -> OwnerId {
        self.psm_registered_owner(psm).unwrap_or(OwnerId::UNOWNED)
    }

    /// Assigns `psm` to `owner`.
    ///
    /// Channels already created for the PSM inherit the new owner, so the
    /// assignment can be made after a channel request has been reported.
    pub(crate) fn set_psm_owner(&mut self, psm: u16, owner: OwnerId) -> Result<(), Error> {
        let entry = self
            .psms
            .iter_mut()
            .find(|entry| entry.psm == psm)
            .ok_or(Error::NotFound)?;
        if entry.reserved || (entry.owner != OwnerId::UNOWNED && entry.owner != owner) {
            return Err(Error::PsmInUse);
        }
        entry.owner = owner;
        for channel in self.channels.iter_mut().flatten() {
            if channel.psm == psm {
                channel.owner = owner;
            }
        }
        Ok(())
    }

    /// Returns the security requirements registered for `psm`.
    pub(crate) fn psm_security(&self, psm: u16) -> Option<SecurityRequirements> {
        self.psm_policy(psm).map(|policy| policy.security)
    }

    /// Updates the cached security state used for the PSM security check.
    ///
    /// Inbound requests that were held with a `Pending` Connection Response
    /// are resolved here: once the new state satisfies the PSM policy the final
    /// response is sent and the channel continues (or the request is reported
    /// to the application when it needs authorization).
    #[must_use]
    pub(crate) fn set_security(
        &mut self,
        handle: ConnHandle,
        security: SecurityState,
        now: Instant,
    ) -> Effects {
        let mut effects = Effects::new();
        let Some(conn_index) = self.connection_index(handle) else {
            return effects;
        };
        if let Some(connection) = self.connections[conn_index].as_mut() {
            connection.security = security;
        }
        for index in 0..self.channels.len() {
            let pending = self.channels[index]
                .as_ref()
                .is_some_and(|channel| channel.handle == handle && channel.security_pending);
            if pending {
                // A queued PDU can fail to enqueue when the signaling queue is
                // full; the request stays pending and is retried on the next
                // security update or duplicate request.
                let _ = self.resolve_pending_security_request(index, conn_index, now, &mut effects);
            }
        }
        effects
    }

    /// Sends the final Connection Response owed for an inbound request that was
    /// answered with `Pending` (§4.3) before the channel is released locally.
    ///
    /// A pending security request is refused as `SecurityBlock`; any other
    /// pending request is refused as `NoResourcesAvailable`. A full signaling
    /// queue is logged and ignored so the channel can still be released.
    fn send_pending_connection_refusal(&mut self, conn_index: usize, index: usize) {
        let Some((remote_cid, request_id, security_pending)) = self
            .channels
            .get(index)
            .and_then(|slot| slot.as_ref())
            .filter(|channel| channel.pending_connection_response)
            .and_then(|channel| {
                Some((
                    channel.remote_cid?,
                    channel.connect_request_id?,
                    channel.security_pending,
                ))
            })
        else {
            return;
        };
        let result = if security_pending {
            ConnectionResult::SecurityBlock
        } else {
            ConnectionResult::NoResourcesAvailable
        };
        let response = response_data(0, remote_cid, result.as_raw(), 0);
        if self
            .send_response(conn_index, request_id, code::CONNECTION_RESPONSE, &response)
            .is_err()
        {
            warn!(
                "l2cap",
                "connection response dropped",
                u16("cid", remote_cid)
            );
        }
    }

    /// Rejects inbound requests on `handle` that are waiting for link security
    /// after authentication or pairing conclusively failed.
    ///
    /// The peer receives the final Connection Response carrying `result`
    /// (normally [`ConnectionResult::SecurityBlock`]) and the retained channel
    /// is released, satisfying Vol 3 Part C §5.2.2.2.
    #[must_use]
    pub(crate) fn security_failed(
        &mut self,
        handle: ConnHandle,
        result: ConnectionResult,
    ) -> Effects {
        let mut effects = Effects::new();
        let Some(conn_index) = self.connection_index(handle) else {
            return effects;
        };
        for index in (0..self.channels.len()).rev() {
            let Some((remote_cid, request_id)) = self.channels[index]
                .as_ref()
                .filter(|channel| channel.handle == handle && channel.security_pending)
                .map(|channel| (channel.remote_cid, channel.connect_request_id))
            else {
                continue;
            };
            let (Some(remote_cid), Some(request_id)) = (remote_cid, request_id) else {
                self.remove_channel(index, result.status(), &mut effects);
                continue;
            };
            let response = response_data(0, remote_cid, result.as_raw(), 0);
            if self
                .send_response(conn_index, request_id, code::CONNECTION_RESPONSE, &response)
                .is_err()
            {
                // The signaling queue is full; the final response cannot be
                // queued. Release the request anyway so a failed security
                // procedure cannot leak it until the ACL link drops.
                warn!(
                    "l2cap",
                    "connection response dropped",
                    u16("cid", remote_cid)
                );
            }
            self.remove_channel(index, result.status(), &mut effects);
        }
        effects
    }

    /// Returns the cached security state for a connection.
    pub(crate) fn connection_security(&self, handle: ConnHandle) -> Option<SecurityState> {
        self.connections
            .iter()
            .flatten()
            .find(|connection| connection.handle == handle)
            .map(|connection| connection.security)
    }

    fn local_mtu_for_psm(&self, psm: u16) -> u16 {
        self.psm_policy(psm)
            .map(|policy| self.clamp_mtu(policy.mtu))
            .unwrap_or_else(|| self.max_mtu())
    }

    /// Returns the default channel parameters for an outbound connection to
    /// `psm`.
    #[must_use]
    pub(crate) fn default_params(&self, psm: u16) -> L2capChannelParams {
        match self.psm_policy(psm) {
            Some(policy) => L2capChannelParams::from_policy(policy, self.local_mtu_for_psm(psm)),
            None => L2capChannelParams::basic(self.max_mtu()),
        }
    }

    /// Clamps the MTU and validates the mode-specific parameters.
    ///
    /// The MPS is bounded by the local MTU so the advertised parameter never
    /// exceeds the channel buffer capacity. A Streaming-mode channel must carry
    /// a finite Flush Timeout (§8.7), and the undefined value `0x0000` is
    /// rejected for every mode (§5.2).
    fn normalize_params(
        &self,
        mut params: L2capChannelParams,
    ) -> Result<L2capChannelParams, Error> {
        params.mtu = self.clamp_mtu(params.mtu);
        if params.flush_timeout == Some(0)
            || (params.mode.is_streaming()
                && !params.flush_timeout.is_some_and(is_finite_flush_timeout))
        {
            return Err(Error::InvalidParameter);
        }
        if params.mode.is_ertm() && !params.ertm.is_valid() {
            return Err(Error::InvalidParameter);
        }
        if params.mode.is_segmented() {
            if !params.segmented.is_valid() {
                return Err(Error::InvalidParameter);
            }
            params.segmented.mps = params.segmented.mps.min(params.mtu);
        }
        Ok(params)
    }

    /// Sends the final Connection Response for a request held with `Pending`
    /// once the link security satisfies the PSM policy.
    ///
    /// Returns `Ok(false)` while the link still does not satisfy the policy, and
    /// `Ok(true)` once the request was resolved (accepted, reported to the
    /// application, or rejected because the PSM disappeared). Errors are only
    /// returned when the final response cannot be queued; the request then stays
    /// pending.
    fn resolve_pending_security_request(
        &mut self,
        index: usize,
        conn_index: usize,
        now: Instant,
        effects: &mut Effects,
    ) -> Result<bool, Error> {
        let Some(channel) = self.channels[index].as_ref() else {
            return Ok(true);
        };
        if !channel.security_pending {
            return Ok(false);
        }
        let handle = channel.handle;
        let psm = channel.psm;
        let security = self.connections[conn_index]
            .as_ref()
            .map_or(SecurityState::NONE, |connection| connection.security);

        let Some(policy) = self.psm_policy(psm) else {
            let (Some(remote_cid), Some(request_id)) =
                (channel.remote_cid, channel.connect_request_id)
            else {
                self.remove_channel(index, Status::UNSUPPORTED_FEATURE, effects);
                return Ok(true);
            };
            let response =
                response_data(0, remote_cid, ConnectionResult::PsmNotSupported.as_raw(), 0);
            self.send_response(conn_index, request_id, code::CONNECTION_RESPONSE, &response)?;
            self.remove_channel(index, Status::UNSUPPORTED_FEATURE, effects);
            return Ok(true);
        };

        if !policy.security.is_satisfied_by(security) {
            return Ok(false);
        }

        let (Some(remote_cid), Some(request_id), local_cid) = (
            channel.remote_cid,
            channel.connect_request_id,
            channel.local_cid,
        ) else {
            self.remove_channel(index, Status::HOST_PROTOCOL_ERROR, effects);
            return Ok(true);
        };

        let auto_accept = policy.auto_accept && !policy.security.authorization;
        if auto_accept {
            let response =
                response_data(local_cid, remote_cid, ConnectionResult::Success.as_raw(), 0);
            self.send_response(conn_index, request_id, code::CONNECTION_RESPONSE, &response)?;
            if let Some(channel) = self.channels[index].as_mut() {
                channel.security_pending = false;
                channel.pending_connection_response = false;
                channel.state = ChannelState::Config;
                channel.local_cfg_sent = false;
                channel.local_cfg_rsp_received = false;
                channel.local_cfg_retried = false;
                channel.remote_cfg_received = false;
                channel.remote_cfg_rsp_sent = false;
                channel.start_configuration(now, self.rtx);
            }
            debug!("l2cap", "pending connection secured", u16("psm", psm));
            merge_effects(effects, self.start_next_configuration(conn_index, now));
        } else {
            if let Some(channel) = self.channels[index].as_mut() {
                channel.security_pending = false;
                // The peer already received a Pending response, so its ERTX
                // timer is running (§6.2.2). Give the application the same
                // bound as the direct authorization path above instead of
                // closing the channel on the shorter RTX.
                channel.deadline = Some(now.wrapping_add(self.ertx));
            }
            debug!(
                "l2cap",
                "pending connection awaiting authorization",
                u16("psm", psm)
            );
            emit(
                effects,
                L2capEvent::ChannelRequest {
                    handle,
                    cid: ChannelId::from_raw(local_cid),
                    psm,
                    owner: self.psm_owner(psm),
                },
            );
        }
        Ok(true)
    }

    /// Marks the channel a length-inconsistent PDU belonged to as unreliable
    /// when it is a reliable Basic-mode channel (Vol 3 Part A §7.2.2).
    ///
    /// Returns whether the target was such a channel, so the receive path can
    /// deliver the indication instead of failing the ingress call.
    fn mark_channel_unreliable(
        &mut self,
        handle: ConnHandle,
        target: RxTarget,
        effects: &mut Effects,
    ) -> bool {
        let RxTarget::Channel(index) = target else {
            return false;
        };
        let Some(channel) = self.channels.get_mut(index).and_then(Option::as_mut) else {
            return false;
        };
        if channel.handle != handle || channel.mode != L2capMode::Basic || !channel.is_reliable() {
            return false;
        }
        if !channel.unreliable {
            channel.unreliable = true;
            emit(
                effects,
                L2capEvent::ChannelUnreliable {
                    handle,
                    cid: ChannelId::from_raw(channel.local_cid),
                    owner: channel.owner,
                },
            );
        }
        true
    }

    fn connection_index(&self, handle: ConnHandle) -> Option<usize> {
        self.connections
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|conn| conn.handle == handle))
    }

    fn channel_index(&self, local_cid: u16) -> Option<usize> {
        self.channels
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|ch| ch.local_cid == local_cid))
    }

    fn free_channel_slot(&mut self) -> Option<usize> {
        if let Some(index) = self.channels.iter().position(Option::is_none) {
            return Some(index);
        }
        if self.channels.len() >= MAX_CHANNELS {
            return None;
        }
        let index = self.channels.len();
        self.channels.push(None).ok()?;
        Some(index)
    }

    fn has_free_channel_slot(&self) -> bool {
        self.channels.iter().any(Option::is_none) || self.channels.len() < MAX_CHANNELS
    }

    fn free_connection_slot(&mut self) -> Option<usize> {
        if let Some(index) = self.connections.iter().position(Option::is_none) {
            return Some(index);
        }
        if self.connections.len() >= MAX_CONNECTIONS {
            return None;
        }
        let index = self.connections.len();
        self.connections.push(None).ok()?;
        Some(index)
    }

    fn allocate_cid(&mut self) -> Option<u16> {
        let start = self.next_cid.max(MIN_DYNAMIC_CID);
        let base = usize::from(start - MIN_DYNAMIC_CID);
        let count = usize::from(u16::MAX - MIN_DYNAMIC_CID) + 1;
        for offset in 0..count {
            let candidate = MIN_DYNAMIC_CID.wrapping_add(((base + offset) % count) as u16);
            if self.channel_index(candidate).is_none() {
                self.next_cid = candidate.wrapping_add(1).max(MIN_DYNAMIC_CID);
                return Some(candidate);
            }
        }
        None
    }
}

fn response_data(destination_cid: u16, source_cid: u16, result: u16, status: u16) -> [u8; 8] {
    let destination = destination_cid.to_le_bytes();
    let source = source_cid.to_le_bytes();
    let result = result.to_le_bytes();
    let status = status.to_le_bytes();
    [
        destination[0],
        destination[1],
        source[0],
        source[1],
        result[0],
        result[1],
        status[0],
        status[1],
    ]
}

fn configure_response_data(
    source_cid: u16,
    result: u16,
    flags: u16,
    echo: &[u8],
) -> Result<Vec<u8, MAX_PDU>, Error> {
    let mut data = Vec::new();
    data.extend_from_slice(&source_cid.to_le_bytes())
        .map_err(|_| Error::BufferTooSmall)?;
    data.extend_from_slice(&flags.to_le_bytes())
        .map_err(|_| Error::BufferTooSmall)?;
    data.extend_from_slice(&result.to_le_bytes())
        .map_err(|_| Error::BufferTooSmall)?;
    data.extend_from_slice(echo)
        .map_err(|_| Error::BufferTooSmall)?;
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gap::MIN_ENCRYPTION_KEY_SIZE;
    use crate::hci::EncryptionEnabled;

    const TEST_PSM: u16 = 0x1001;
    const SOURCE_CID: u16 = 0x0040;

    fn connection_request(psm: u16, source_cid: u16, identifier: u8) -> std::vec::Vec<u8> {
        let mut command = std::vec::Vec::new();
        command.push(code::CONNECTION_REQUEST);
        command.push(identifier);
        command.extend_from_slice(&4u16.to_le_bytes());
        command.extend_from_slice(&psm.to_le_bytes());
        command.extend_from_slice(&source_cid.to_le_bytes());

        let mut pdu = std::vec::Vec::new();
        pdu.extend_from_slice(&(command.len() as u16).to_le_bytes());
        pdu.extend_from_slice(&SIGNALING_CID.to_le_bytes());
        pdu.extend_from_slice(&command);
        pdu
    }

    fn echo_request(identifier: u8) -> std::vec::Vec<u8> {
        let mut command = std::vec::Vec::new();
        command.push(code::ECHO_REQUEST);
        command.push(identifier);
        command.extend_from_slice(&0u16.to_le_bytes());

        let mut pdu = std::vec::Vec::new();
        pdu.extend_from_slice(&(command.len() as u16).to_le_bytes());
        pdu.extend_from_slice(&SIGNALING_CID.to_le_bytes());
        pdu.extend_from_slice(&command);
        pdu
    }

    fn poll_signaling(state: &mut L2capState<2, 4, 64>, now: Instant) -> std::vec::Vec<u8> {
        let mut out = [0u8; 64];
        let capacity = out.len();
        let tx = state
            .poll_tx(&mut out, capacity, now)
            .expect("expected a signaling PDU");
        assert_eq!(tx.pb, PbFlag::FirstNonFlushable);
        out[..tx.len].to_vec()
    }

    fn result_code(pdu: &[u8]) -> u16 {
        u16::from_le_bytes([pdu[12], pdu[13]])
    }

    fn connection_response(
        destination_cid: u16,
        source_cid: u16,
        result: u16,
        identifier: u8,
    ) -> std::vec::Vec<u8> {
        let mut data = std::vec::Vec::new();
        data.extend_from_slice(&destination_cid.to_le_bytes());
        data.extend_from_slice(&source_cid.to_le_bytes());
        data.extend_from_slice(&result.to_le_bytes());
        data.extend_from_slice(&0u16.to_le_bytes());

        let mut command = std::vec::Vec::new();
        command.push(code::CONNECTION_RESPONSE);
        command.push(identifier);
        command.extend_from_slice(&(data.len() as u16).to_le_bytes());
        command.extend_from_slice(&data);

        let mut pdu = std::vec::Vec::new();
        pdu.extend_from_slice(&(command.len() as u16).to_le_bytes());
        pdu.extend_from_slice(&SIGNALING_CID.to_le_bytes());
        pdu.extend_from_slice(&command);
        pdu
    }

    /// Registers an encrypted-link PSM and returns the state with a link that is
    /// not yet encrypted.
    fn pending_state() -> (L2capState<2, 4, 64>, ConnHandle) {
        let mut state =
            L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
        let handle = ConnHandle::new(1).unwrap();
        state
            .register_psm(
                TEST_PSM,
                PsmPolicy::accepting(MIN_MTU).with_security(SecurityRequirements::encrypted()),
            )
            .unwrap();
        state.add_connection(handle).unwrap();
        (state, handle)
    }

    fn encrypted() -> SecurityState {
        SecurityState {
            encryption: EncryptionEnabled::OnAesCcm,
            key_size: MIN_ENCRYPTION_KEY_SIZE,
            ..SecurityState::NONE
        }
    }

    #[test]
    fn inbound_security_block_is_pending_then_succeeds() {
        let now = Instant::from_micros(0);
        let (mut state, handle) = pending_state();

        let effects = state
            .receive(
                handle,
                PbFlag::Complete,
                &connection_request(TEST_PSM, SOURCE_CID, 7),
                now,
            )
            .unwrap();
        assert_eq!(
            effects.as_slice(),
            &[L2capEvent::SecurityRequired {
                handle,
                psm: TEST_PSM,
                requirements: SecurityRequirements::encrypted(),
                owner: OwnerId::UNOWNED,
            }]
        );

        let pending = poll_signaling(&mut state, now);
        assert_eq!(pending[4], code::CONNECTION_RESPONSE);
        assert_eq!(pending[5], 7);
        assert_eq!(result_code(&pending), ConnectionResult::Pending.as_raw());
        let channel = state.channels().next().expect("request retained");
        assert_eq!(channel.state, ChannelState::WaitConnect);
        assert_eq!(channel.remote_cid, Some(SOURCE_CID));

        // The Pending response is bounded by the local ERTX timer too.
        assert_eq!(
            state.next_deadline(),
            Some(now.wrapping_add(Duration::from_secs(300)))
        );

        let effects = state.set_security(handle, encrypted(), now);
        assert!(effects.is_empty());

        let success = poll_signaling(&mut state, now);
        assert_eq!(success[5], 7);
        assert_eq!(result_code(&success), ConnectionResult::Success.as_raw());
        let channel = state.channels().next().expect("channel retained");
        assert_eq!(channel.state, ChannelState::Config);

        // Normal configuration follows the final response.
        let configure = poll_signaling(&mut state, now);
        assert_eq!(configure[4], code::CONFIGURE_REQUEST);
    }

    #[test]
    fn inbound_security_block_is_pending_then_fails() {
        let now = Instant::from_micros(0);
        let (mut state, handle) = pending_state();
        state
            .receive(
                handle,
                PbFlag::Complete,
                &connection_request(TEST_PSM, SOURCE_CID, 3),
                now,
            )
            .unwrap();
        assert_eq!(
            result_code(&poll_signaling(&mut state, now)),
            ConnectionResult::Pending.as_raw()
        );

        let effects = state.security_failed(handle, ConnectionResult::SecurityBlock);
        assert!(matches!(
            effects.as_slice(),
            [L2capEvent::ChannelClosed { cid, reason, .. }]
                if cid.raw() >= MIN_DYNAMIC_CID && *reason == Status::INSUFFICIENT_SECURITY
        ));

        let response = poll_signaling(&mut state, now);
        assert_eq!(response[5], 3);
        assert_eq!(
            result_code(&response),
            ConnectionResult::SecurityBlock.as_raw()
        );
        assert_eq!(state.channels().count(), 0);
    }

    #[test]
    fn duplicate_request_while_pending_repeats_pending() {
        let now = Instant::from_micros(0);
        let (mut state, handle) = pending_state();
        let request = connection_request(TEST_PSM, SOURCE_CID, 9);
        state
            .receive(handle, PbFlag::Complete, &request, now)
            .unwrap();
        assert_eq!(
            result_code(&poll_signaling(&mut state, now)),
            ConnectionResult::Pending.as_raw()
        );

        // The peer retransmits with the same identifier because it missed the
        // Pending response. The responder repeats it instead of rejecting the
        // source CID as a new allocation.
        let effects = state
            .receive(handle, PbFlag::Complete, &request, now)
            .unwrap();
        assert!(effects.is_empty());
        assert_eq!(
            result_code(&poll_signaling(&mut state, now)),
            ConnectionResult::Pending.as_raw()
        );
        assert_eq!(state.channels().count(), 1);
    }

    #[test]
    fn pending_security_request_does_not_block_signaling() {
        let now = Instant::from_micros(0);
        let (mut state, handle) = pending_state();
        state
            .receive(
                handle,
                PbFlag::Complete,
                &connection_request(TEST_PSM, SOURCE_CID, 1),
                now,
            )
            .unwrap();
        assert_eq!(
            result_code(&poll_signaling(&mut state, now)),
            ConnectionResult::Pending.as_raw()
        );

        // Another signaling command is still served while the channel is held.
        state
            .receive(handle, PbFlag::Complete, &echo_request(2), now)
            .unwrap();
        let response = poll_signaling(&mut state, now);
        assert_eq!(response[4], code::ECHO_RESPONSE);
        assert_eq!(response[5], 2);
    }

    #[test]
    fn disconnect_releases_pending_security_request() {
        let now = Instant::from_micros(0);
        let (mut state, handle) = pending_state();
        state
            .receive(
                handle,
                PbFlag::Complete,
                &connection_request(TEST_PSM, SOURCE_CID, 5),
                now,
            )
            .unwrap();
        assert_eq!(state.channels().count(), 1);

        let effects = state.remove_connection(handle, Status::CONNECTION_TERMINATED_BY_LOCAL_HOST);
        assert!(matches!(
            effects.as_slice(),
            [L2capEvent::ChannelClosed { .. }]
        ));
        assert_eq!(state.channels().count(), 0);
        assert_eq!(state.connection_security(handle), None);
    }

    #[test]
    fn psm_ownership_is_exclusive_and_updates_in_place() {
        let mut state =
            L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
        let owner = OwnerId::new(3);
        state
            .register_psm_for(0x1001, owner, PsmPolicy::accepting(MIN_MTU))
            .unwrap();
        assert_eq!(state.psm_owner(0x1001), owner);

        // The same owner may update the policy.
        state
            .register_psm_for(0x1001, owner, PsmPolicy::manual(MIN_MTU))
            .unwrap();
        assert_eq!(state.psm_owner(0x1001), owner);

        // Another owner, or an unowned registration, cannot replace it.
        assert_eq!(
            state.register_psm_for(0x1001, OwnerId::new(4), PsmPolicy::accepting(MIN_MTU)),
            Err(Error::PsmInUse)
        );
        assert_eq!(
            state.register_psm(0x1001, PsmPolicy::accepting(MIN_MTU)),
            Err(Error::PsmInUse)
        );
        assert_eq!(
            state.set_psm_owner(0x1001, OwnerId::new(4)),
            Err(Error::PsmInUse)
        );

        // Core-reserved PSMs reject every facade.
        state
            .register_psm_reserved(0x0001, PsmPolicy::accepting(MIN_MTU))
            .unwrap();
        assert_eq!(
            state.register_psm_for(0x0001, owner, PsmPolicy::accepting(MIN_MTU)),
            Err(Error::PsmInUse)
        );

        assert_eq!(
            state.set_psm_owner(0x1003, OwnerId::new(1)),
            Err(Error::NotFound)
        );
    }

    #[test]
    fn l2cap_timers_are_clamped_to_spec_ranges() {
        // Too small: RTX clamps up to 1 s, ERTX up to 60 s.
        let state = L2capState::<2, 4, 64>::new(Duration::ZERO, Duration::from_secs(1));
        assert_eq!(state.rtx, Duration::from_secs(1));
        assert_eq!(state.ertx, Duration::from_secs(60));

        // Too large: RTX clamps down to 60 s, ERTX to the 300 s maximum.
        let state = L2capState::<2, 4, 64>::new(Duration::from_secs(999), Duration::from_secs(999));
        assert_eq!(state.rtx, Duration::from_secs(60));
        assert_eq!(state.ertx, Duration::from_secs(300));

        // In-range values are preserved.
        let state = L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
        assert_eq!(state.rtx, Duration::from_secs(30));
        assert_eq!(state.ertx, Duration::from_secs(300));
    }

    /// The host sleeps until this deadline, so a later one on another channel
    /// must not hide the one that is due first.
    #[test]
    fn next_deadline_is_the_earliest_of_all_channels() {
        let start = Instant::ZERO;
        let later = start.wrapping_add(Duration::from_secs(20));
        let rtx = Duration::from_secs(30);
        for order in [[start, later], [later, start]] {
            let mut state = L2capState::<2, 4, 64>::new(rtx, Duration::from_secs(300));
            for (raw, now) in (1..).zip(order) {
                let handle = ConnHandle::new(raw).unwrap();
                state.add_connection(handle).unwrap();
                state.connect(handle, TEST_PSM, now).unwrap();
            }
            assert_eq!(state.next_deadline(), Some(start.wrapping_add(rtx)));
        }
    }

    #[test]
    fn pending_connection_response_uses_ertx() {
        let now = Instant::from_micros(0);
        let mut state =
            L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
        let handle = ConnHandle::new(1).unwrap();
        state.add_connection(handle).unwrap();
        let cid = state.connect(handle, TEST_PSM, now).unwrap();

        // The first transmission is guarded by RTX.
        assert_eq!(
            state.next_deadline(),
            Some(now.wrapping_add(Duration::from_secs(30)))
        );
        let request = poll_signaling(&mut state, now);
        assert_eq!(request[4], code::CONNECTION_REQUEST);
        let identifier = request[5];

        // A Pending response replaces RTX with ERTX.
        let response = connection_response(
            cid.raw(),
            SOURCE_CID,
            ConnectionResult::Pending.as_raw(),
            identifier,
        );
        state
            .receive(handle, PbFlag::Complete, &response, now)
            .unwrap();
        assert_eq!(
            state.next_deadline(),
            Some(now.wrapping_add(Duration::from_secs(300)))
        );

        // 59 s after the Pending response the channel is still alive; the 30 s
        // RTX would have torn it down.
        let alive = now.wrapping_add(Duration::from_secs(59));
        assert!(state.handle_timeout(alive).is_empty());
        assert_eq!(
            state.channel(cid).map(|channel| channel.state),
            Some(ChannelState::WaitConnectRsp)
        );

        // The 300 s maximum still terminates the pending channel.
        let expired = now.wrapping_add(Duration::from_secs(301));
        let effects = state.handle_timeout(expired);
        assert!(
            effects
                .iter()
                .any(|effect| matches!(effect, L2capEvent::ChannelClosed { cid: closed, .. } if *closed == cid)),
            "pending channel did not time out: {effects:?}"
        );
        assert!(state.channel(cid).is_none());
    }

    #[test]
    fn final_response_cancels_ertx() {
        let now = Instant::from_micros(0);
        let mut state =
            L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
        let handle = ConnHandle::new(1).unwrap();
        state.add_connection(handle).unwrap();
        let cid = state.connect(handle, TEST_PSM, now).unwrap();
        let request = poll_signaling(&mut state, now);
        let identifier = request[5];

        let pending = connection_response(
            cid.raw(),
            SOURCE_CID,
            ConnectionResult::Pending.as_raw(),
            identifier,
        );
        state
            .receive(handle, PbFlag::Complete, &pending, now)
            .unwrap();

        // The final response arrives just before ERTX would expire and returns
        // the channel to the ordinary RTX-guarded configuration deadline.
        let final_now = now.wrapping_add(Duration::from_secs(299));
        let success = connection_response(
            cid.raw(),
            SOURCE_CID,
            ConnectionResult::Success.as_raw(),
            identifier,
        );
        state
            .receive(handle, PbFlag::Complete, &success, final_now)
            .unwrap();
        assert_eq!(
            state.next_deadline(),
            Some(final_now.wrapping_add(Duration::from_secs(30)))
        );
        assert_eq!(
            state.channel(cid).map(|channel| channel.state),
            Some(ChannelState::Config)
        );
        let configure = poll_signaling(&mut state, final_now);
        assert_eq!(configure[4], code::CONFIGURE_REQUEST);
    }

    #[test]
    fn inbound_pending_response_uses_ertx() {
        let now = Instant::from_micros(0);
        let mut state =
            L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
        let handle = ConnHandle::new(1).unwrap();
        state
            .register_psm(TEST_PSM, PsmPolicy::manual(MIN_MTU))
            .unwrap();
        state.add_connection(handle).unwrap();

        let effects = state
            .receive(
                handle,
                PbFlag::Complete,
                &connection_request(TEST_PSM, SOURCE_CID, 4),
                now,
            )
            .unwrap();
        let cid = match effects.as_slice() {
            [L2capEvent::ChannelRequest { cid, .. }] => *cid,
            other => panic!("expected a channel request, got {other:?}"),
        };

        state.reject(cid, ConnectionResult::Pending, now).unwrap();
        let pending = poll_signaling(&mut state, now);
        assert_eq!(pending[5], 4);
        assert_eq!(result_code(&pending), ConnectionResult::Pending.as_raw());
        assert_eq!(
            state.next_deadline(),
            Some(now.wrapping_add(Duration::from_secs(300)))
        );

        let alive = now.wrapping_add(Duration::from_secs(59));
        assert!(state.handle_timeout(alive).is_empty());
        assert!(state.channel(cid).is_some());
    }

    #[test]
    fn manual_inbound_request_is_held_with_pending_until_accepted() {
        let now = Instant::from_micros(0);
        let mut state =
            L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
        let handle = ConnHandle::new(1).unwrap();
        state
            .register_psm(TEST_PSM, PsmPolicy::manual(MIN_MTU))
            .unwrap();
        state.add_connection(handle).unwrap();

        let effects = state
            .receive(
                handle,
                PbFlag::Complete,
                &connection_request(TEST_PSM, SOURCE_CID, 11),
                now,
            )
            .unwrap();
        let cid = match effects.as_slice() {
            [L2capEvent::ChannelRequest { cid, .. }] => *cid,
            other => panic!("expected a channel request, got {other:?}"),
        };

        // The stack answers immediately with Pending and holds the channel
        // under ERTX while the application decides (§6.1.1, §6.2.2).
        let pending = poll_signaling(&mut state, now);
        assert_eq!(pending[5], 11);
        assert_eq!(result_code(&pending), ConnectionResult::Pending.as_raw());
        assert_eq!(
            state.next_deadline(),
            Some(now.wrapping_add(Duration::from_secs(300)))
        );
        let alive = now.wrapping_add(Duration::from_secs(59));
        assert!(state.handle_timeout(alive).is_empty());
        assert!(state.channel(cid).is_some());

        // Accepting sends the final Success response and starts configuration.
        state.accept(cid, alive).unwrap();
        let success = poll_signaling(&mut state, alive);
        assert_eq!(success[5], 11);
        assert_eq!(result_code(&success), ConnectionResult::Success.as_raw());
        assert_eq!(
            state.next_deadline(),
            Some(alive.wrapping_add(Duration::from_secs(30)))
        );
    }

    #[test]
    fn authorization_pending_response_uses_ertx() {
        let now = Instant::from_micros(0);
        let mut state =
            L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
        let handle = ConnHandle::new(1).unwrap();
        state
            .register_psm(
                TEST_PSM,
                PsmPolicy::accepting(MIN_MTU).with_security(SecurityRequirements {
                    authorization: true,
                    ..SecurityRequirements::NONE
                }),
            )
            .unwrap();
        state.add_connection(handle).unwrap();

        let effects = state
            .receive(
                handle,
                PbFlag::Complete,
                &connection_request(TEST_PSM, SOURCE_CID, 6),
                now,
            )
            .unwrap();
        let cid = match effects.as_slice() {
            [L2capEvent::ChannelRequest { cid, .. }] => *cid,
            other => panic!("expected a channel request, got {other:?}"),
        };

        let pending = poll_signaling(&mut state, now);
        assert_eq!(pending[5], 6);
        assert_eq!(result_code(&pending), ConnectionResult::Pending.as_raw());
        assert_eq!(
            state.next_deadline(),
            Some(now.wrapping_add(Duration::from_secs(300)))
        );
        assert!(
            state
                .handle_timeout(now.wrapping_add(Duration::from_secs(59)))
                .is_empty()
        );

        // Accepting resolves the pending request and restores the RTX-guarded
        // configuration deadline.
        state.accept(cid, now).unwrap();
        assert_eq!(
            state.next_deadline(),
            Some(now.wrapping_add(Duration::from_secs(30)))
        );
    }

    #[test]
    fn ordinary_connection_response_uses_rtx() {
        let now = Instant::from_micros(0);
        let mut state =
            L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
        let handle = ConnHandle::new(1).unwrap();
        state.add_connection(handle).unwrap();
        let cid = state.connect(handle, TEST_PSM, now).unwrap();
        assert_eq!(
            state.next_deadline(),
            Some(now.wrapping_add(Duration::from_secs(30)))
        );

        let effects = state.handle_timeout(now.wrapping_add(Duration::from_secs(30)));
        assert!(
            effects
                .iter()
                .any(|effect| matches!(effect, L2capEvent::ChannelClosed { cid: closed, .. } if *closed == cid)),
            "unanswered request did not time out: {effects:?}"
        );
    }
    #[test]
    fn duplicate_pending_connection_response_does_not_extend_ertx() {
        let now = Instant::from_micros(0);
        let mut state =
            L2capState::<2, 4, 64>::new(Duration::from_secs(30), Duration::from_secs(300));
        let handle = ConnHandle::new(1).unwrap();
        state.add_connection(handle).unwrap();
        let cid = state.connect(handle, TEST_PSM, now).unwrap();
        let request = poll_signaling(&mut state, now);
        let identifier = request[5];
        let pending = connection_response(
            cid.raw(),
            SOURCE_CID,
            ConnectionResult::Pending.as_raw(),
            identifier,
        );
        state
            .receive(handle, PbFlag::Complete, &pending, now)
            .unwrap();
        assert_eq!(
            state.next_deadline(),
            Some(now.wrapping_add(Duration::from_secs(300)))
        );

        let duplicate_now = now.wrapping_add(Duration::from_secs(200));
        let effects = state
            .receive(handle, PbFlag::Complete, &pending, duplicate_now)
            .unwrap();
        assert!(effects.is_empty(), "duplicate Pending must be silent");
        assert_eq!(
            state.next_deadline(),
            Some(now.wrapping_add(Duration::from_secs(300))),
            "a duplicate Pending response must not restart ERTX"
        );
        assert_eq!(state.protocol_errors(), 0);

        // The original 300 s bound still closes the channel even though the
        // duplicate arrived at 200 s.
        let expired = now.wrapping_add(Duration::from_secs(301));
        let effects = state.handle_timeout(expired);
        assert!(effects.iter().any(|effect| matches!(
            effect,
            L2capEvent::ChannelClosed { cid: closed, .. } if *closed == cid
        )));
        assert!(state.channel(cid).is_none());
    }
}

#[cfg(test)]
pub(crate) mod tests_support {
    use super::*;

    /// Adds an open Basic-mode channel on `handle` with the given CIDs.
    pub(crate) fn add_open_basic_channel(
        state: &mut L2capState<2, 4, 64>,
        handle: ConnHandle,
        local_cid: u16,
        remote_cid: u16,
    ) -> ChannelId {
        let params = L2capChannelParams::basic(64);
        let index = state.free_channel_slot().expect("free channel slot");
        state.channels[index] = Some(Channel::new(
            handle,
            local_cid,
            Some(remote_cid),
            0x1001,
            OwnerId::UNOWNED,
            ChannelDirection::Outbound,
            ChannelState::Open,
            params,
            params.accept_modes,
            None,
        ));
        ChannelId::from_raw(local_cid)
    }

    /// Adds an open ERTM channel on `handle` with the given CIDs.
    pub(crate) fn add_open_ertm_channel(
        state: &mut L2capState<2, 4, 64>,
        handle: ConnHandle,
        local_cid: u16,
        remote_cid: u16,
    ) -> ChannelId {
        let params = L2capChannelParams::enhanced_retransmission(
            64,
            SegmentedParams { mps: 64, fcs: true },
            ErtmParams::new(),
        );
        let index = state.free_channel_slot().expect("free channel slot");
        let mut channel = Channel::new(
            handle,
            local_cid,
            Some(remote_cid),
            0x1001,
            OwnerId::UNOWNED,
            ChannelDirection::Outbound,
            ChannelState::Open,
            params,
            params.accept_modes,
            None,
        );
        channel.segmented = Some(SegmentedChannel::new_ertm(
            &params.segmented,
            &params.segmented,
            &params.ertm,
            &params.ertm,
        ));
        state.channels[index] = Some(channel);
        ChannelId::from_raw(local_cid)
    }
}
