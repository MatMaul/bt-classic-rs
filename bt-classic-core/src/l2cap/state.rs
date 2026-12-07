//! The bounded L2CAP state machine.
//!
//! One [`L2capState`] is owned by the stack. It contains the channel table, the
//! PSM registry, and per-connection signaling and reassembly state. All buffers
//! are fixed-size; no allocation is required.

use crate::{debug, info, warn};

use crate::collections::{Deque, Vec};

use super::reliability::{self, ErtmChannel, ErtmRxResult, ErtmTimeout, ErtmTxFrame};
use super::signal::{
    self, Command, CommandIter, MAX_PDU, code, config_result, extended_features, info_result,
    info_type, option,
};
use super::{
    ChannelDirection, ChannelId, ChannelInfo, ChannelState, ConnectionResult, DEFAULT_MTU,
    ErtmCounters, ErtmParams, L2capChannelParams, L2capMode, L2capModeMask, MIN_DYNAMIC_CID,
    MIN_MTU, OwnerId, PsmPolicy, SIGNALING_CID,
};
use crate::addr::ConnHandle;
use crate::error::Error;
use crate::gap::{SecurityRequirements, SecurityState};
use crate::hci::{PbFlag, Status};
use crate::time::{Duration, Instant};
use crate::wire::Reader;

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
const MAX_SIGNALING_TX: usize = 4;

/// Maximum number of application events produced by one operation.
pub(crate) const MAX_EFFECTS: usize = 16;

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
    ErtmFlush {
        handle: ConnHandle,
        cid: ChannelId,
        first_seq: u8,
        last_seq: u8,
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
}

impl PendingKind {
    const fn channel(self) -> usize {
        match self {
            Self::Connect(index) | Self::Configure(index) | Self::Disconnect(index) => index,
        }
    }
}

/// One outstanding outbound signaling request per connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingRequest {
    identifier: u8,
    kind: PendingKind,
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
    Ertm { index: usize, frame: ErtmTxFrame },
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
    Ertm(usize),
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
        }
    }

    fn start(&mut self) {
        self.active = true;
        self.header_len = 0;
        self.expected = 0;
        self.received = 0;
        self.cid = 0;
        self.target = RxTarget::None;
    }

    fn reset(&mut self) {
        self.active = false;
        self.header_len = 0;
        self.expected = 0;
        self.received = 0;
        self.cid = 0;
        self.target = RxTarget::None;
    }
}

/// Per-connection L2CAP state.
struct ConnectionState {
    handle: ConnHandle,
    security: SecurityState,
    next_identifier: u8,
    pending: Option<PendingRequest>,
    signal_rx: Vec<u8, MAX_PDU>,
    signal_tx: Deque<SignalPdu, MAX_SIGNALING_TX>,
    tx_active: Option<TxActive>,
    rx: RxPdu,
}

impl ConnectionState {
    fn new(handle: ConnHandle) -> Self {
        Self {
            handle,
            security: SecurityState::NONE,
            next_identifier: 1,
            pending: None,
            signal_rx: Vec::new(),
            signal_tx: Deque::new(),
            tx_active: None,
            rx: RxPdu::new(),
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
    remote_mode: Option<L2capMode>,
    remote_ertm: Option<ErtmParams>,
    ertm: Option<ErtmChannel>,
    rx_buf: Vec<u8, L2CAP_MTU>,
    rx_ready: bool,
    tx_buf: Vec<u8, L2CAP_MTU>,
    tx_pending: bool,
    local_cfg_sent: bool,
    local_cfg_rsp_received: bool,
    /// Whether the local configuration was already retried in the other mode
    /// after the peer rejected it.
    local_cfg_retried: bool,
    /// The identifier of a Configure Request from the peer whose response is
    /// deferred until the local Configure Request completes.
    ///
    /// When the peer requests another mode while our own Configure Request is
    /// still outstanding, the channel cannot be re-requested yet. The response
    /// waits so the replacement request reaches the peer before it leaves the
    /// configuration state; a peer that is already open would treat it as a
    /// reconfiguration and may close the channel.
    deferred_config_response: Option<u8>,
    remote_cfg_received: bool,
    remote_cfg_rsp_sent: bool,
    connect_request_id: Option<u8>,
    /// A local disconnect could not be sent yet because another signaling
    /// transaction was outstanding. It is sent when that transaction finishes.
    disconnect_deferred: bool,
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
            remote_mode: None,
            remote_ertm: None,
            ertm: None,
            rx_buf: Vec::new(),
            rx_ready: false,
            tx_buf: Vec::new(),
            tx_pending: false,
            local_cfg_sent: false,
            local_cfg_rsp_received: false,
            local_cfg_retried: false,
            deferred_config_response: None,
            remote_cfg_received: false,
            remote_cfg_rsp_sent: false,
            connect_request_id: None,
            disconnect_deferred: false,
            deadline,
        }
    }

    fn info(&self) -> ChannelInfo {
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
            mode: self.mode,
            flush_timeout: self.params.flush_timeout,
            ertm: self.mode.is_ertm().then_some(self.params.ertm),
            remote_ertm: self.remote_ertm,
            ertm_stalled: self.ertm.as_ref().is_some_and(ErtmChannel::stalled),
            ertm_counters: self.ertm.as_ref().map(ErtmChannel::counters),
        }
    }

    fn set_params(&mut self, params: L2capChannelParams) {
        self.mode = params.mode;
        self.local_mtu = params.mtu;
        self.params = params;
    }
}

/// The L2CAP layer state owned by the stack.
pub(crate) struct L2capState<
    const MAX_CONNECTIONS: usize,
    const MAX_CHANNELS: usize,
    const L2CAP_MTU: usize,
> {
    channels: Vec<Option<Channel<L2CAP_MTU>>, MAX_CHANNELS>,
    connections: Vec<Option<ConnectionState>, MAX_CONNECTIONS>,
    psms: Vec<PsmEntry, MAX_PSMS>,
    next_cid: u16,
    rtx: Duration,
    protocol_errors: u32,
    removed_ertm: ErtmCounters,
}

impl<const MAX_CONNECTIONS: usize, const MAX_CHANNELS: usize, const L2CAP_MTU: usize>
    L2capState<MAX_CONNECTIONS, MAX_CHANNELS, L2CAP_MTU>
{
    /// Creates an empty L2CAP state with the given signaling retransmission
    /// timeout.
    #[must_use]
    pub(crate) fn new(rtx: Duration) -> Self {
        Self {
            channels: Vec::new(),
            connections: Vec::new(),
            psms: Vec::new(),
            next_cid: MIN_DYNAMIC_CID,
            rtx,
            protocol_errors: 0,
            removed_ertm: ErtmCounters::default(),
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
        psm != 0 && psm & 1 == 1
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
    pub(crate) fn set_security(&mut self, handle: ConnHandle, security: SecurityState) {
        if let Some(index) = self.connection_index(handle)
            && let Some(connection) = self.connections[index].as_mut()
        {
            connection.security = security;
        }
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
    /// exceeds the channel buffer capacity.
    fn normalize_params(
        &self,
        mut params: L2capChannelParams,
    ) -> Result<L2capChannelParams, Error> {
        params.mtu = self.clamp_mtu(params.mtu);
        if params.mode.is_ertm() {
            if !params.ertm.is_valid() {
                return Err(Error::InvalidParameter);
            }
            params.ertm.mps = params.ertm.mps.min(params.mtu);
        }
        Ok(params)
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

fn configure_response_data(source_cid: u16, result: u16, echo: &[u8]) -> Vec<u8, MAX_PDU> {
    let mut data = Vec::new();
    let _ = data.extend_from_slice(&source_cid.to_le_bytes());
    let _ = data.extend_from_slice(&0u16.to_le_bytes());
    let _ = data.extend_from_slice(&result.to_le_bytes());
    let _ = data.extend_from_slice(echo);
    data
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn psm_ownership_is_exclusive_and_updates_in_place() {
        let mut state = L2capState::<2, 4, 64>::new(Duration::from_millis(100));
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
}
