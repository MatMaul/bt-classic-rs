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

    /// Returns the facade that owns `psm`.
    pub(crate) fn psm_owner(&self, psm: u16) -> OwnerId {
        self.psms
            .iter()
            .find(|entry| entry.psm == psm)
            .map_or(OwnerId::UNOWNED, |entry| entry.owner)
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

    // ---- public operations ----

    /// Registers or updates a PSM policy.
    pub(crate) fn register_psm(&mut self, psm: u16, policy: PsmPolicy) -> Result<(), Error> {
        if !Self::valid_psm(psm) {
            return Err(Error::InvalidParameter);
        }

        let mtu = self.clamp_mtu(policy.mtu);
        if policy.accept_modes.is_empty() {
            return Err(Error::InvalidParameter);
        }
        // Auto-accept has no application-supplied parameters, so its default
        // mode must be permitted by the policy. Manual accept validates the
        // selected mode when `l2cap_accept`/`l2cap_accept_with_params` is called.
        if policy.auto_accept && !policy.accept_modes.contains(policy.mode) {
            return Err(Error::InvalidParameter);
        }

        let mut ertm = policy.ertm;
        if policy.mode.is_ertm()
            || policy
                .accept_modes
                .contains(L2capMode::EnhancedRetransmission)
        {
            if !ertm.is_valid() {
                return Err(Error::InvalidParameter);
            }
            ertm.mps = ertm.mps.min(mtu);
        }

        let policy = PsmPolicy {
            auto_accept: policy.auto_accept,
            security: policy.security,
            mtu,
            mode: policy.mode,
            accept_modes: policy.accept_modes,
            flush_timeout: policy.flush_timeout,
            ertm,
        };

        debug!("l2cap", "psm registered", |line| {
            line.u16("psm", psm);
            line.text(if policy.mode.is_ertm() {
                "ertm"
            } else {
                "basic"
            });
            line.u16("mtu", mtu);
            line.bool("auto_accept", policy.auto_accept);
        });

        if let Some(entry) = self.psms.iter_mut().find(|entry| entry.psm == psm) {
            entry.policy = policy;
            return Ok(());
        }

        self.psms
            .push(PsmEntry {
                psm,
                policy,
                owner: OwnerId::UNOWNED,
            })
            .map_err(|_| Error::NoResources)
    }

    /// Creates an outbound channel and sends a Connection Request.
    pub(crate) fn connect(
        &mut self,
        handle: ConnHandle,
        psm: u16,
        now: Instant,
    ) -> Result<ChannelId, Error> {
        let params = self.default_params(psm);
        self.connect_with(handle, psm, params, now)
    }

    /// Creates an outbound channel with explicit parameters.
    pub(crate) fn connect_with(
        &mut self,
        handle: ConnHandle,
        psm: u16,
        params: L2capChannelParams,
        now: Instant,
    ) -> Result<ChannelId, Error> {
        if !Self::valid_psm(psm) {
            return Err(Error::InvalidParameter);
        }

        let params = self.normalize_params(params)?;
        let conn_index = self.connection_index(handle).ok_or(Error::NotFound)?;
        if self.connections[conn_index]
            .as_ref()
            .is_some_and(|conn| conn.pending.is_some())
        {
            return Err(Error::WouldBlock);
        }

        if let Some(requirements) = self.psm_security(psm) {
            let security = self.connections[conn_index]
                .as_ref()
                .map(|connection| connection.security)
                .unwrap_or(SecurityState::NONE);
            if !requirements.is_satisfied_by(security) {
                return Err(Error::InsufficientSecurity);
            }
        }

        let channel_index = self.free_channel_slot().ok_or(Error::NoResources)?;
        let local_cid = self.allocate_cid().ok_or(Error::NoResources)?;
        let deadline = now.wrapping_add(self.rtx);
        let owner = self.psm_owner(psm);

        self.channels[channel_index] = Some(Channel::new(
            handle,
            local_cid,
            None,
            psm,
            owner,
            ChannelDirection::Outbound,
            ChannelState::WaitConnectRsp,
            params,
            params.accept_modes,
            Some(deadline),
        ));

        let request = [
            psm.to_le_bytes()[0],
            psm.to_le_bytes()[1],
            local_cid.to_le_bytes()[0],
            local_cid.to_le_bytes()[1],
        ];
        if let Err(error) = self.send_request(
            conn_index,
            PendingKind::Connect(channel_index),
            code::CONNECTION_REQUEST,
            &request,
        ) {
            self.channels[channel_index] = None;
            return Err(error);
        }

        Ok(ChannelId::from_raw(local_cid))
    }

    /// Accepts an inbound channel request with the policy's default parameters.
    pub(crate) fn accept(&mut self, cid: ChannelId, now: Instant) -> Result<Effects, Error> {
        self.accept_inner(cid, None, now)
    }

    /// Accepts an inbound channel request with explicit parameters.
    pub(crate) fn accept_with(
        &mut self,
        cid: ChannelId,
        params: L2capChannelParams,
        now: Instant,
    ) -> Result<Effects, Error> {
        self.accept_inner(cid, Some(params), now)
    }

    fn accept_inner(
        &mut self,
        cid: ChannelId,
        params: Option<L2capChannelParams>,
        now: Instant,
    ) -> Result<Effects, Error> {
        let index = self.channel_index(cid.raw()).ok_or(Error::NotFound)?;
        let (handle, remote_cid, request_id, accept_modes, current_params) = {
            let channel = self.channels[index].as_ref().ok_or(Error::NotFound)?;
            if channel.state != ChannelState::WaitConnect {
                return Err(Error::UnexpectedEvent);
            }
            (
                channel.handle,
                channel.remote_cid.ok_or(Error::UnexpectedEvent)?,
                channel.connect_request_id.ok_or(Error::UnexpectedEvent)?,
                channel.accept_modes,
                channel.params,
            )
        };

        let params = match params {
            Some(params) => {
                let params = self.normalize_params(params)?;
                if !accept_modes.contains(params.mode) {
                    return Err(Error::InvalidParameter);
                }
                params
            }
            None => {
                if !accept_modes.contains(current_params.mode) {
                    return Err(Error::InvalidParameter);
                }
                current_params
            }
        };

        let conn_index = self.connection_index(handle).ok_or(Error::NotFound)?;
        let response = response_data(cid.raw(), remote_cid, ConnectionResult::Success.as_raw(), 0);
        self.send_response(conn_index, request_id, code::CONNECTION_RESPONSE, &response)?;

        if let Some(channel) = self.channels[index].as_mut() {
            channel.set_params(params);
            channel.state = ChannelState::Config;
            channel.local_cfg_sent = false;
            channel.local_cfg_rsp_received = false;
            channel.local_cfg_retried = false;
            channel.deferred_config_response = None;
            channel.remote_cfg_received = false;
            channel.remote_cfg_rsp_sent = false;
            channel.deadline = Some(now.wrapping_add(self.rtx));
        }

        Ok(self.start_next_configuration(conn_index, now))
    }

    /// Rejects an inbound channel request.
    pub(crate) fn reject(
        &mut self,
        cid: ChannelId,
        result: ConnectionResult,
        now: Instant,
    ) -> Result<Effects, Error> {
        let mut effects = Effects::new();
        let index = self.channel_index(cid.raw()).ok_or(Error::NotFound)?;
        let (handle, remote_cid, request_id) = {
            let channel = self.channels[index].as_ref().ok_or(Error::NotFound)?;
            if channel.state != ChannelState::WaitConnect {
                return Err(Error::UnexpectedEvent);
            }
            (
                channel.handle,
                channel.remote_cid.ok_or(Error::UnexpectedEvent)?,
                channel.connect_request_id.ok_or(Error::UnexpectedEvent)?,
            )
        };

        if result == ConnectionResult::Success {
            return Err(Error::InvalidParameter);
        }

        let conn_index = self.connection_index(handle).ok_or(Error::NotFound)?;
        let response = response_data(0, remote_cid, result.as_raw(), 0);
        self.send_response(conn_index, request_id, code::CONNECTION_RESPONSE, &response)?;

        if result == ConnectionResult::Pending {
            if let Some(channel) = self.channels[index].as_mut() {
                channel.deadline = Some(now.wrapping_add(self.rtx));
            }
        } else {
            self.remove_channel(index, result.status(), &mut effects);
        }

        Ok(effects)
    }

    /// Sends an SDU on an open channel.
    pub(crate) fn send(&mut self, cid: ChannelId, data: &[u8]) -> Result<(), Error> {
        let max_mtu = self.max_mtu();
        let index = self.channel_index(cid.raw()).ok_or(Error::NotFound)?;
        let channel = self.channels[index].as_mut().ok_or(Error::NotFound)?;

        if channel.state != ChannelState::Open {
            return Err(Error::UnexpectedEvent);
        }
        if data.len() > L2CAP_MTU {
            return Err(Error::BufferTooSmall);
        }

        let remote_mtu = channel.remote_mtu.unwrap_or(DEFAULT_MTU).min(max_mtu);
        if data.len() > usize::from(remote_mtu) {
            return Err(Error::InvalidParameter);
        }

        let Channel {
            ertm,
            tx_buf,
            tx_pending,
            mode,
            ..
        } = channel;
        if mode.is_ertm() {
            let ertm = ertm.as_mut().ok_or(Error::UnexpectedEvent)?;
            if ertm.tx_active() {
                return Err(Error::WouldBlock);
            }
            ertm.start_sdu(data.len())?;
            tx_buf.clear();
            tx_buf
                .extend_from_slice(data)
                .map_err(|_| Error::BufferTooSmall)?;
            return Ok(());
        }

        if *tx_pending {
            return Err(Error::WouldBlock);
        }
        tx_buf.clear();
        tx_buf
            .extend_from_slice(data)
            .map_err(|_| Error::BufferTooSmall)?;
        *tx_pending = true;
        Ok(())
    }

    /// Closes a channel, sending a Disconnection Request when appropriate.
    pub(crate) fn disconnect(&mut self, cid: ChannelId, now: Instant) -> Result<Effects, Error> {
        let mut effects = Effects::new();
        let index = self.channel_index(cid.raw()).ok_or(Error::NotFound)?;
        let (handle, state, remote_cid) = {
            let channel = self.channels[index].as_ref().ok_or(Error::NotFound)?;
            (channel.handle, channel.state, channel.remote_cid)
        };
        let conn_index = self.connection_index(handle).ok_or(Error::NotFound)?;

        match state {
            ChannelState::Open => {
                if self.connections[conn_index]
                    .as_ref()
                    .is_some_and(|conn| conn.pending.is_some())
                {
                    // Another channel owns the single outstanding signaling
                    // transaction. Keep the channel open and send the
                    // Disconnection Request as soon as that transaction
                    // completes; dropping it locally would leave the peer with
                    // a stale channel.
                    if let Some(channel) = self.channels[index].as_mut() {
                        channel.state = ChannelState::WaitDisconnect;
                        channel.disconnect_deferred = true;
                        channel.deadline = Some(now.wrapping_add(self.rtx));
                    }
                    debug!("l2cap", "disconnect deferred", u16("cid", cid.raw()));
                    return Ok(effects);
                }
                let remote_cid = remote_cid.ok_or(Error::UnexpectedEvent)?;
                let data = [
                    remote_cid.to_le_bytes()[0],
                    remote_cid.to_le_bytes()[1],
                    cid.raw().to_le_bytes()[0],
                    cid.raw().to_le_bytes()[1],
                ];
                self.send_request(
                    conn_index,
                    PendingKind::Disconnect(index),
                    code::DISCONNECTION_REQUEST,
                    &data,
                )?;
                if let Some(channel) = self.channels[index].as_mut() {
                    channel.state = ChannelState::WaitDisconnect;
                    channel.deadline = Some(now.wrapping_add(self.rtx));
                }
                Ok(effects)
            }
            ChannelState::WaitDisconnect => Err(Error::WouldBlock),
            _ => {
                debug!("l2cap", "disconnect before open", u16("cid", cid.raw()));
                self.remove_channel(index, Status::SUCCESS, &mut effects);
                merge_effects(&mut effects, self.start_next_configuration(conn_index, now));
                Ok(effects)
            }
        }
    }

    /// Returns a snapshot of one channel.
    pub(crate) fn channel(&self, cid: ChannelId) -> Option<ChannelInfo> {
        self.channel_index(cid.raw())
            .and_then(|index| self.channels[index].as_ref())
            .map(Channel::info)
    }

    /// Assigns an existing channel to `owner`.
    pub(crate) fn set_channel_owner(
        &mut self,
        cid: ChannelId,
        owner: OwnerId,
    ) -> Result<(), Error> {
        let index = self.channel_index(cid.raw()).ok_or(Error::NotFound)?;
        let channel = self.channels[index].as_mut().ok_or(Error::NotFound)?;
        channel.owner = owner;
        Ok(())
    }

    /// Iterates over the current channels.
    pub(crate) fn channels(&self) -> impl Iterator<Item = ChannelInfo> + '_ {
        self.channels.iter().flatten().map(Channel::info)
    }

    /// Returns the number of malformed or out-of-sequence PDUs observed.
    #[must_use]
    pub(crate) const fn protocol_errors(&self) -> u32 {
        self.protocol_errors
    }

    /// Returns the reliability counters for `cid`, if it is an ERTM channel.
    pub(crate) fn ertm_counters(&self, cid: ChannelId) -> Option<ErtmCounters> {
        self.channel_index(cid.raw())
            .and_then(|index| self.channels[index].as_ref())
            .and_then(|channel| channel.ertm.as_ref())
            .map(ErtmChannel::counters)
    }

    /// Returns reliability counters accumulated across all channels, including
    /// channels that have been torn down.
    #[must_use]
    pub(crate) fn ertm_totals(&self) -> ErtmCounters {
        let mut totals = self.removed_ertm;
        for channel in self.channels.iter().flatten() {
            if let Some(ertm) = channel.ertm.as_ref() {
                totals.accumulate(ertm.counters());
            }
        }
        totals
    }

    /// Marks a received SDU as consumed by the application.
    pub(crate) fn mark_rx_consumed(&mut self, cid: ChannelId) {
        if let Some(channel) = self
            .channel_index(cid.raw())
            .and_then(|index| self.channels[index].as_mut())
        {
            channel.rx_ready = false;
            if let Some(ertm) = channel.ertm.as_mut() {
                ertm.rx_consumed();
            }
        }
    }

    /// Returns whether a complete SDU is waiting on `cid`.
    #[must_use]
    pub(crate) fn has_rx(&self, cid: ChannelId) -> bool {
        self.channel_index(cid.raw())
            .and_then(|index| self.channels[index].as_ref())
            .is_some_and(|channel| channel.rx_ready)
    }

    /// Marks the buffered SDU as consumed without discarding it.
    pub(crate) fn clear_rx(&mut self, cid: ChannelId) {
        if let Some(channel) = self
            .channel_index(cid.raw())
            .and_then(|index| self.channels[index].as_mut())
        {
            channel.rx_ready = false;
            if let Some(ertm) = channel.ertm.as_mut() {
                ertm.rx_consumed();
            }
        }
    }

    /// Borrows the buffered SDU on `cid`.
    pub(crate) fn rx_data(&self, cid: ChannelId) -> Option<&[u8]> {
        self.channel_index(cid.raw())
            .and_then(|index| self.channels[index].as_ref())
            .map(|channel| channel.rx_buf.as_slice())
    }

    /// Resets the connection-level reassembly state, rolling back a partial
    /// ERTM PDU if one was in progress.
    fn reset_rx_pdu(&mut self, conn_index: usize) -> Result<(), Error> {
        let target = self
            .connections
            .get(conn_index)
            .and_then(Option::as_ref)
            .map_or(RxTarget::None, |conn| conn.rx.target);
        self.connections
            .get_mut(conn_index)
            .and_then(Option::as_mut)
            .ok_or(Error::NotFound)?
            .rx
            .reset();
        self.abort_ertm_rx(target);
        Ok(())
    }

    /// Discards a partial ERTM PDU and restores the SDU reassembly snapshot.
    fn abort_ertm_rx(&mut self, target: RxTarget) {
        if let RxTarget::Ertm(index) = target
            && let Some(channel) = self.channels[index].as_mut()
        {
            let Channel { ertm, rx_buf, .. } = channel;
            if let Some(ertm) = ertm.as_mut() {
                ertm.abort_pdu(rx_buf);
            }
        }
    }

    // ---- ingress ----

    /// Reassembles and processes an incoming ACL payload.
    pub(crate) fn receive(
        &mut self,
        handle: ConnHandle,
        pb: PbFlag,
        data: &[u8],
        now: Instant,
    ) -> Result<Effects, Error> {
        let conn_index = self.connection_index(handle).ok_or(Error::NotFound)?;
        let mut effects = Effects::new();

        if pb.is_first() {
            let abandoned = {
                let conn = self.connections[conn_index]
                    .as_mut()
                    .ok_or(Error::NotFound)?;
                let abandoned = if conn.rx.active {
                    conn.rx.target
                } else {
                    RxTarget::None
                };
                if conn.rx.active {
                    conn.rx.reset();
                    self.protocol_errors = self.protocol_errors.saturating_add(1);
                }
                conn.rx.start();
                abandoned
            };
            self.abort_ertm_rx(abandoned);
        } else if !self.connections[conn_index]
            .as_ref()
            .is_some_and(|conn| conn.rx.active)
        {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            return Err(Error::Malformed);
        }

        let complete = pb.is_complete();
        let mut offset = 0usize;
        let mut close_channel = None;

        // Collect the four-byte L2CAP header, possibly across fragments.
        let initial_header_len = self.connections[conn_index]
            .as_ref()
            .map_or(0, |conn| conn.rx.header_len);
        if initial_header_len < signal::HEADER_LEN {
            let header_len = initial_header_len;

            let take = (signal::HEADER_LEN - header_len).min(data.len() - offset);
            if take == 0 {
                if complete {
                    self.reset_rx_pdu(conn_index)?;
                    self.protocol_errors = self.protocol_errors.saturating_add(1);
                    return Err(Error::Malformed);
                }
                return Ok(effects);
            }

            {
                let conn = self.connections[conn_index]
                    .as_mut()
                    .ok_or(Error::NotFound)?;
                conn.rx.header[header_len..header_len + take]
                    .copy_from_slice(&data[offset..offset + take]);
                conn.rx.header_len += take;
                conn.rx.received += take;
            }
            offset += take;

            if header_len + take < signal::HEADER_LEN {
                if complete {
                    self.reset_rx_pdu(conn_index)?;
                    self.protocol_errors = self.protocol_errors.saturating_add(1);
                    return Err(Error::Malformed);
                }
                return Ok(effects);
            }

            let (length, cid) = {
                let header = self.connections[conn_index]
                    .as_ref()
                    .ok_or(Error::NotFound)?
                    .rx
                    .header;
                (
                    usize::from(u16::from_le_bytes([header[0], header[1]])),
                    u16::from_le_bytes([header[2], header[3]]),
                )
            };
            let expected = signal::HEADER_LEN + length;

            let mut target = RxTarget::Discard;
            if cid == SIGNALING_CID {
                if length <= signal::MAX_PDU {
                    target = RxTarget::Signaling;
                } else {
                    self.protocol_errors = self.protocol_errors.saturating_add(1);
                    emit(
                        &mut effects,
                        L2capEvent::RxOverrun {
                            handle,
                            cid: None,
                            owner: OwnerId::UNOWNED,
                        },
                    );
                }
            } else if let Some(index) = self.channel_index(cid) {
                let (channel_handle, owner, state, mode, busy, capacity, local_mps, fcs) = {
                    let channel = self.channels[index].as_ref().ok_or(Error::NotFound)?;
                    let (local_mps, fcs) = channel
                        .ertm
                        .as_ref()
                        .map(|ertm| (ertm.local_mps(), ertm.rx_fcs()))
                        .unwrap_or((channel.params.ertm.mps, channel.params.ertm.fcs));
                    (
                        channel.handle,
                        channel.owner,
                        channel.state,
                        channel.mode,
                        channel.rx_ready,
                        usize::from(channel.local_mtu).min(L2CAP_MTU),
                        local_mps,
                        fcs,
                    )
                };

                if channel_handle != handle {
                    self.protocol_errors = self.protocol_errors.saturating_add(1);
                    emit(
                        &mut effects,
                        L2capEvent::RxOverrun {
                            handle,
                            cid: ChannelId::new(cid),
                            owner,
                        },
                    );
                } else if state != ChannelState::Open {
                    self.protocol_errors = self.protocol_errors.saturating_add(1);
                    close_channel = Some(index);
                } else if mode.is_ertm() {
                    let fcs_len = if fcs { 2 } else { 0 };
                    if length < 2 + fcs_len || length - 2 - fcs_len > usize::from(local_mps) {
                        self.protocol_errors = self.protocol_errors.saturating_add(1);
                        emit(
                            &mut effects,
                            L2capEvent::RxOverrun {
                                handle,
                                cid: ChannelId::new(cid),
                                owner,
                            },
                        );
                    } else {
                        let info_len = length - 2 - fcs_len;
                        let header = self.connections[conn_index]
                            .as_ref()
                            .ok_or(Error::NotFound)?
                            .rx
                            .header;
                        if let Some(channel) = self.channels[index].as_mut()
                            && let Some(ertm) = channel.ertm.as_mut()
                        {
                            ertm.begin_pdu(&header, info_len, fcs_len);
                            target = RxTarget::Ertm(index);
                        }
                    }
                } else if busy || length > capacity {
                    self.protocol_errors = self.protocol_errors.saturating_add(1);
                    emit(
                        &mut effects,
                        L2capEvent::RxOverrun {
                            handle,
                            cid: ChannelId::new(cid),
                            owner,
                        },
                    );
                } else {
                    target = RxTarget::Channel(index);
                }
            } else {
                self.protocol_errors = self.protocol_errors.saturating_add(1);
                emit(
                    &mut effects,
                    L2capEvent::RxOverrun {
                        handle,
                        cid: ChannelId::new(cid),
                        owner: OwnerId::UNOWNED,
                    },
                );
            }

            {
                let conn = self.connections[conn_index]
                    .as_mut()
                    .ok_or(Error::NotFound)?;
                conn.rx.cid = cid;
                conn.rx.expected = expected;
                conn.rx.target = target;
            }

            match target {
                RxTarget::Signaling => {
                    self.connections[conn_index]
                        .as_mut()
                        .ok_or(Error::NotFound)?
                        .signal_rx
                        .clear();
                }
                RxTarget::Channel(index) => {
                    if let Some(channel) = self.channels[index].as_mut() {
                        channel.rx_buf.clear();
                    }
                }
                RxTarget::Ertm(_) => {}
                RxTarget::None | RxTarget::Discard => {}
            }

            if let Some(index) = close_channel.take() {
                self.remove_channel(index, Status::HOST_PROTOCOL_ERROR, &mut effects);
                merge_effects(&mut effects, self.start_next_configuration(conn_index, now));
            }
        }

        // Copy the PDU payload into its destination buffer.
        loop {
            let (received, expected, target) = {
                let conn = self.connections[conn_index]
                    .as_ref()
                    .ok_or(Error::NotFound)?;
                (conn.rx.received, conn.rx.expected, conn.rx.target)
            };
            if received >= expected {
                break;
            }
            if offset >= data.len() {
                if complete {
                    self.reset_rx_pdu(conn_index)?;
                    self.protocol_errors = self.protocol_errors.saturating_add(1);
                    return Err(Error::Malformed);
                }
                return Ok(effects);
            }

            let count = (expected - received).min(data.len() - offset);
            match target {
                RxTarget::Signaling => {
                    let conn = self.connections[conn_index]
                        .as_mut()
                        .ok_or(Error::NotFound)?;
                    let _ = conn
                        .signal_rx
                        .extend_from_slice(&data[offset..offset + count]);
                    conn.rx.received += count;
                }
                RxTarget::Channel(index) => {
                    if let Some(channel) = self.channels[index].as_mut() {
                        let _ = channel
                            .rx_buf
                            .extend_from_slice(&data[offset..offset + count]);
                    }
                    self.connections[conn_index]
                        .as_mut()
                        .ok_or(Error::NotFound)?
                        .rx
                        .received += count;
                }
                RxTarget::Ertm(index) => {
                    let payload_offset = received.saturating_sub(signal::HEADER_LEN);
                    if let Some(channel) = self.channels[index].as_mut() {
                        let ready = channel.rx_ready;
                        let Channel { ertm, rx_buf, .. } = channel;
                        if let Some(ertm) = ertm.as_mut() {
                            ertm.ingest(
                                rx_buf,
                                ready,
                                payload_offset,
                                &data[offset..offset + count],
                            );
                        }
                    }
                    self.connections[conn_index]
                        .as_mut()
                        .ok_or(Error::NotFound)?
                        .rx
                        .received += count;
                }
                RxTarget::None | RxTarget::Discard => {
                    self.connections[conn_index]
                        .as_mut()
                        .ok_or(Error::NotFound)?
                        .rx
                        .received += count;
                }
            }
            offset += count;
        }

        let (target, _cid) = {
            let conn = self.connections[conn_index]
                .as_ref()
                .ok_or(Error::NotFound)?;
            (conn.rx.target, conn.rx.cid)
        };
        self.connections[conn_index]
            .as_mut()
            .ok_or(Error::NotFound)?
            .rx
            .reset();

        match target {
            RxTarget::Signaling => {
                let mut pdu = [0u8; signal::MAX_PDU];
                let length = {
                    let conn = self.connections[conn_index]
                        .as_ref()
                        .ok_or(Error::NotFound)?;
                    pdu[..conn.signal_rx.len()].copy_from_slice(&conn.signal_rx);
                    conn.signal_rx.len()
                };
                if self
                    .process_signaling(conn_index, &pdu[..length], now, &mut effects)
                    .is_err()
                {
                    self.protocol_errors = self.protocol_errors.saturating_add(1);
                }
            }
            RxTarget::Channel(index) => {
                if let Some(channel) = self.channels[index].as_mut()
                    && channel.state == ChannelState::Open
                    && !channel.rx_ready
                {
                    channel.rx_ready = true;
                    emit(
                        &mut effects,
                        L2capEvent::Data {
                            handle,
                            cid: ChannelId::from_raw(channel.local_cid),
                            owner: channel.owner,
                        },
                    );
                }
            }
            RxTarget::Ertm(index) => {
                let mut result = ErtmRxResult::default();
                let mut cid = None;
                let mut owner = OwnerId::UNOWNED;
                if let Some(channel) = self.channels[index].as_mut() {
                    cid = Some(ChannelId::from_raw(channel.local_cid));
                    owner = channel.owner;
                    let Channel {
                        ertm,
                        rx_buf,
                        tx_buf,
                        rx_ready,
                        ..
                    } = channel;
                    if let Some(ertm) = ertm.as_mut() {
                        result = ertm.finish_pdu(rx_buf, now);
                    }
                    if result.tx_complete {
                        tx_buf.clear();
                    }
                    if result.data && !*rx_ready {
                        *rx_ready = true;
                    }
                }
                if let Some(cid) = cid {
                    if result.data {
                        emit(&mut effects, L2capEvent::Data { handle, cid, owner });
                    }
                    if result.tx_complete {
                        emit(&mut effects, L2capEvent::TxReady { cid, owner });
                    }
                }
            }
            RxTarget::None | RxTarget::Discard => {}
        }

        if offset < data.len() {
            // A complete PDU was already processed; trailing bytes are
            // malformed but must not discard events produced by the PDU.
            self.protocol_errors = self.protocol_errors.saturating_add(1);
        }

        Ok(effects)
    }

    // ---- timers ----

    /// Returns the earliest channel deadline.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        let mut deadline = None;
        for channel in self.channels.iter().flatten() {
            let channel_deadline = match (channel.deadline, channel.ertm.as_ref()) {
                (Some(protocol), Some(ertm)) => match ertm.next_deadline() {
                    Some(reliability) if Instant::reached(reliability, protocol) => {
                        Some(reliability)
                    }
                    _ => Some(protocol),
                },
                (Some(protocol), None) => Some(protocol),
                (None, Some(ertm)) => ertm.next_deadline(),
                (None, None) => None,
            };
            if let Some(channel_deadline) = channel_deadline {
                deadline = Some(match deadline {
                    Some(current) => {
                        if Instant::reached(channel_deadline, current) {
                            channel_deadline
                        } else {
                            current
                        }
                    }
                    None => channel_deadline,
                });
            }
        }
        deadline
    }

    /// Expires channels whose configuration or connection deadline has passed.
    #[must_use]
    pub(crate) fn handle_timeout(&mut self, now: Instant) -> Effects {
        let mut effects = Effects::new();
        for index in 0..self.channels.len() {
            let Some((handle, expired)) = self.channels[index].as_ref().map(|channel| {
                (
                    channel.handle,
                    channel
                        .deadline
                        .is_some_and(|deadline| Instant::reached(now, deadline)),
                )
            }) else {
                continue;
            };
            if !expired {
                continue;
            }

            let conn_index = self.connection_index(handle);
            if let Some(conn_index) = conn_index
                && let Some(conn) = self.connections[conn_index].as_mut()
                && conn
                    .pending
                    .is_some_and(|pending| pending.kind.channel() == index)
            {
                conn.pending = None;
            }

            warn!("l2cap", "channel timeout", |line| {
                line.u16("handle", handle.raw());
                line.u16(
                    "cid",
                    self.channels[index]
                        .as_ref()
                        .map_or(0, |channel| channel.local_cid),
                );
                if let Some(channel) = self.channels[index].as_ref() {
                    line.text(match channel.state {
                        ChannelState::WaitConnect => "wait-connect",
                        ChannelState::WaitConnectRsp => "wait-connect-rsp",
                        ChannelState::Config => "config",
                        ChannelState::Open => "open",
                        ChannelState::WaitDisconnect => "wait-disconnect",
                        ChannelState::Closed => "closed",
                    });
                }
            });
            self.remove_channel(index, Status::HOST_TIMEOUT, &mut effects);
            if let Some(conn_index) = conn_index {
                merge_effects(&mut effects, self.start_next_configuration(conn_index, now));
            }
        }

        for index in 0..self.channels.len() {
            let Some(handle) = self.channels[index].as_ref().map(|channel| channel.handle) else {
                continue;
            };
            let timeout = self.channels[index]
                .as_mut()
                .and_then(|channel| channel.ertm.as_mut())
                .map_or(ErtmTimeout::None, |ertm| ertm.handle_timeout(now));
            if timeout != ErtmTimeout::Fatal {
                continue;
            }

            let conn_index = self.connection_index(handle);
            warn!(
                "l2cap",
                "ertm timeout",
                u16("handle", handle.raw()),
                u16(
                    "cid",
                    self.channels[index]
                        .as_ref()
                        .map_or(0, |channel| channel.local_cid),
                )
            );
            self.remove_channel(index, Status::CONNECTION_TIMEOUT, &mut effects);
            if let Some(conn_index) = conn_index {
                merge_effects(&mut effects, self.start_next_configuration(conn_index, now));
            }
        }
        effects
    }

    // ---- connection lifecycle ----

    /// Creates the per-connection L2CAP state.
    pub(crate) fn add_connection(&mut self, handle: ConnHandle) -> Result<(), Error> {
        if self.connection_index(handle).is_some() {
            return Ok(());
        }
        let index = self.free_connection_slot().ok_or(Error::NoResources)?;
        self.connections[index] = Some(ConnectionState::new(handle));
        Ok(())
    }

    /// Closes every channel on a connection and releases its signaling state.
    #[must_use]
    pub(crate) fn remove_connection(&mut self, handle: ConnHandle, reason: Status) -> Effects {
        let mut effects = Effects::new();
        for index in 0..self.channels.len() {
            if self.channels[index]
                .as_ref()
                .is_some_and(|channel| channel.handle == handle)
            {
                self.remove_channel(index, reason, &mut effects);
            }
        }
        if let Some(index) = self.connection_index(handle) {
            self.connections[index] = None;
        }
        effects
    }

    /// Discards in-flight TX state after a controller flush.
    #[must_use]
    pub(crate) fn flush(&mut self, handle: ConnHandle) -> Effects {
        let mut effects = Effects::new();
        if let Some(index) = self.connection_index(handle)
            && let Some(conn) = self.connections[index].as_mut()
        {
            conn.tx_active = None;
            conn.signal_tx.clear();
        }

        for channel in self.channels.iter_mut().flatten() {
            if channel.handle != handle {
                continue;
            }
            if let Some(ertm) = channel.ertm.as_mut() {
                let flushed = ertm.flush();
                if flushed.aborted {
                    channel.tx_buf.clear();
                    emit(
                        &mut effects,
                        L2capEvent::TxReady {
                            cid: ChannelId::from_raw(channel.local_cid),
                            owner: channel.owner,
                        },
                    );
                }
                if let Some((first_seq, last_seq)) = flushed.lost {
                    emit(
                        &mut effects,
                        L2capEvent::ErtmFlush {
                            handle,
                            cid: ChannelId::from_raw(channel.local_cid),
                            first_seq,
                            last_seq,
                            owner: channel.owner,
                        },
                    );
                }
            } else if channel.tx_pending {
                channel.tx_pending = false;
                channel.tx_buf.clear();
                emit(
                    &mut effects,
                    L2capEvent::TxReady {
                        cid: ChannelId::from_raw(channel.local_cid),
                        owner: channel.owner,
                    },
                );
            }
        }
        effects
    }

    // ---- egress ----

    /// Writes the next L2CAP fragment into `out`.
    pub(crate) fn poll_tx(&mut self, out: &mut [u8], max: usize, now: Instant) -> Option<L2capTx> {
        let max = max.min(out.len());
        if max == 0 {
            return None;
        }

        for conn_index in 0..self.connections.len() {
            let Some(handle) = self.connections[conn_index]
                .as_ref()
                .map(|conn| conn.handle)
            else {
                continue;
            };

            let source = match self.connections[conn_index]
                .as_ref()
                .and_then(|conn| conn.tx_active)
            {
                Some(active) => active.source,
                None => {
                    let has_signal = self.connections[conn_index]
                        .as_ref()
                        .is_some_and(|conn| !conn.signal_tx.is_empty());
                    if has_signal {
                        TxSource::Signal
                    } else {
                        let ertm =
                            self.channels
                                .iter_mut()
                                .enumerate()
                                .find_map(|(index, slot)| {
                                    let channel = slot.as_mut()?;
                                    if channel.handle != handle {
                                        return None;
                                    }
                                    let Channel { ertm, tx_buf, .. } = channel;
                                    let ertm = ertm.as_mut()?;
                                    if !ertm.has_tx() {
                                        return None;
                                    }
                                    let frame = ertm.next_frame(now, tx_buf)?;
                                    Some(TxSource::Ertm { index, frame })
                                });
                        match ertm {
                            Some(source) => source,
                            None => match self.channels.iter().position(|slot| {
                                slot.as_ref().is_some_and(|ch| {
                                    ch.handle == handle && ch.tx_pending && ch.ertm.is_none()
                                })
                            }) {
                                Some(index) => TxSource::Channel(index),
                                None => continue,
                            },
                        }
                    }
                }
            };

            let offset = self.connections[conn_index]
                .as_ref()
                .and_then(|conn| conn.tx_active)
                .map_or(0, |active| active.offset);

            let total = match source {
                TxSource::Signal => {
                    4 + self.connections[conn_index]
                        .as_ref()
                        .and_then(|conn| conn.signal_tx.front())
                        .map(|pdu| pdu.data.len())?
                }
                TxSource::Channel(index) => {
                    4 + self.channels[index].as_ref().map(|ch| ch.tx_buf.len())?
                }
                TxSource::Ertm { index, frame } => {
                    let channel = self.channels[index].as_ref()?;
                    let fcs = channel.ertm.as_ref().is_some_and(ErtmChannel::tx_fcs);
                    frame.encoded_len(fcs)
                }
            };

            if offset >= total {
                if let Some(conn) = self.connections[conn_index].as_mut() {
                    conn.tx_active = None;
                }
                continue;
            }

            let len = (total - offset).min(max);
            let pb = if offset == 0 {
                if len == total {
                    PbFlag::Complete
                } else {
                    PbFlag::FirstFlushable
                }
            } else {
                PbFlag::Continuing
            };

            match source {
                TxSource::Signal => {
                    let conn = self.connections[conn_index].as_ref()?;
                    let pdu = conn.signal_tx.front()?;
                    let length = (pdu.data.len() as u16).to_le_bytes();
                    let cid = SIGNALING_CID.to_le_bytes();
                    let header = [length[0], length[1], cid[0], cid[1]];
                    write_pdu(&mut out[..len], &header, &pdu.data, offset);
                }
                TxSource::Channel(index) => {
                    let channel = self.channels[index].as_ref()?;
                    // The CID field names the peer's channel endpoint, not the
                    // local one.
                    let cid = channel.remote_cid?;
                    let length = (channel.tx_buf.len() as u16).to_le_bytes();
                    let cid = cid.to_le_bytes();
                    let header = [length[0], length[1], cid[0], cid[1]];
                    write_pdu(&mut out[..len], &header, &channel.tx_buf, offset);
                }
                TxSource::Ertm { index, frame } => {
                    let channel = self.channels[index].as_ref()?;
                    let fcs = channel.ertm.as_ref().is_some_and(ErtmChannel::tx_fcs);
                    let cid = channel.remote_cid.unwrap_or(channel.local_cid);
                    reliability::write_frame(
                        &frame,
                        cid,
                        fcs,
                        &channel.tx_buf,
                        offset,
                        &mut out[..len],
                    );
                }
            }

            let end = offset + len;
            let completed = if end == total {
                match source {
                    TxSource::Signal => {
                        self.connections[conn_index].as_mut()?.signal_tx.pop_front();
                        None
                    }
                    TxSource::Channel(index) => {
                        let channel = self.channels[index].as_mut()?;
                        channel.tx_pending = false;
                        channel.tx_buf.clear();
                        Some(ChannelId::from_raw(channel.local_cid))
                    }
                    TxSource::Ertm { .. } => None,
                }
            } else {
                None
            };

            if let Some(conn) = self.connections[conn_index].as_mut() {
                conn.tx_active = if end == total {
                    None
                } else {
                    Some(TxActive {
                        source,
                        offset: end,
                    })
                };
            }

            return Some(L2capTx {
                handle,
                pb,
                len,
                completed,
            });
        }

        None
    }

    // ---- signaling helpers ----

    fn send_request(
        &mut self,
        conn_index: usize,
        kind: PendingKind,
        command: u8,
        data: &[u8],
    ) -> Result<(), Error> {
        let conn = self.connections[conn_index]
            .as_mut()
            .ok_or(Error::NotFound)?;
        if conn.pending.is_some() {
            return Err(Error::WouldBlock);
        }

        let identifier = conn.allocate_identifier();
        let pdu = signal::encode(command, identifier, data)?;
        conn.signal_tx
            .push_back(SignalPdu {
                data: pdu,
                channel: Some(kind.channel()),
            })
            .map_err(|_| Error::NoResources)?;
        conn.pending = Some(PendingRequest { identifier, kind });
        Ok(())
    }

    fn send_response(
        &mut self,
        conn_index: usize,
        identifier: u8,
        command: u8,
        data: &[u8],
    ) -> Result<(), Error> {
        let conn = self.connections[conn_index]
            .as_mut()
            .ok_or(Error::NotFound)?;
        let pdu = signal::encode(command, identifier, data)?;
        conn.signal_tx
            .push_back(SignalPdu {
                data: pdu,
                channel: None,
            })
            .map_err(|_| Error::NoResources)
    }

    fn start_next_configuration(&mut self, conn_index: usize, now: Instant) -> Effects {
        let mut effects = Effects::new();
        let Some(handle) = self.connections[conn_index]
            .as_ref()
            .map(|conn| conn.handle)
        else {
            return effects;
        };
        if self.connections[conn_index]
            .as_ref()
            .is_some_and(|conn| conn.pending.is_some())
        {
            return effects;
        }

        // A mode switch asked for while a sibling channel owned the signaling
        // channel kept its Configure Response waiting. The replacement request
        // must reach the peer before that response, while the peer is still
        // configuring, so send it first and answer immediately afterwards.
        if let Some(index) = self.channels.iter().position(|slot| {
            slot.as_ref().is_some_and(|channel| {
                channel.handle == handle
                    && channel.state == ChannelState::Config
                    && !channel.local_cfg_sent
                    && channel.deferred_config_response.is_some()
            })
        }) {
            let identifier = self.channels[index]
                .as_ref()
                .and_then(|channel| channel.deferred_config_response);
            if self.send_configure_request(index, conn_index, now).is_ok() {
                if let Some(channel) = self.channels[index].as_mut() {
                    channel.deferred_config_response = None;
                }
                if let Some(identifier) = identifier
                    && self
                        .send_configure_accept(index, conn_index, identifier)
                        .is_ok()
                    && let Some(channel) = self.channels[index].as_mut()
                {
                    channel.remote_cfg_rsp_sent = true;
                }
                self.try_open(index, &mut effects);
            }
            return effects;
        }

        // A disconnect deferred behind another signaling transaction takes
        // priority over starting a new configuration.
        if let Some(index) = self.channels.iter().position(|slot| {
            slot.as_ref().is_some_and(|channel| {
                channel.handle == handle
                    && channel.state == ChannelState::WaitDisconnect
                    && channel.disconnect_deferred
            })
        }) {
            let Some(channel) = self.channels[index].as_ref() else {
                return effects;
            };
            let (Some(remote_cid), local_cid) = (channel.remote_cid, channel.local_cid) else {
                return effects;
            };
            let data = [
                remote_cid.to_le_bytes()[0],
                remote_cid.to_le_bytes()[1],
                local_cid.to_le_bytes()[0],
                local_cid.to_le_bytes()[1],
            ];
            if self
                .send_request(
                    conn_index,
                    PendingKind::Disconnect(index),
                    code::DISCONNECTION_REQUEST,
                    &data,
                )
                .is_ok()
                && let Some(channel) = self.channels[index].as_mut()
            {
                channel.disconnect_deferred = false;
                channel.deadline = Some(now.wrapping_add(self.rtx));
            }
            return effects;
        }

        let Some(index) = self.channels.iter().position(|slot| {
            slot.as_ref().is_some_and(|channel| {
                channel.handle == handle
                    && channel.state == ChannelState::Config
                    && !channel.local_cfg_sent
            })
        }) else {
            return effects;
        };

        let _ = self.send_configure_request(index, conn_index, now);
        effects
    }

    /// Sends a Configure Request for one channel.
    ///
    /// The caller must ensure that no other signaling request is outstanding.
    fn send_configure_request(
        &mut self,
        index: usize,
        conn_index: usize,
        now: Instant,
    ) -> Result<(), Error> {
        let (remote_cid, local_mtu, params) = {
            let Some(channel) = self.channels[index].as_ref() else {
                return Ok(());
            };
            let Some(remote_cid) = channel.remote_cid else {
                return Ok(());
            };
            (remote_cid, channel.local_mtu, channel.params)
        };

        // MTU (4) + flush timeout (4) + RFC (11) + FCS (3) + the fixed
        // destination CID and flags (4).
        let mut request = Vec::<u8, 32>::new();
        let _ = request.extend_from_slice(&remote_cid.to_le_bytes());
        let _ = request.extend_from_slice(&0u16.to_le_bytes());
        let _ = request.extend_from_slice(&[option::MTU, 2]);
        let _ = request.extend_from_slice(&local_mtu.to_le_bytes());
        if let Some(flush_timeout) = params.flush_timeout {
            let _ = request.extend_from_slice(&[option::FLUSH_TIMEOUT, 2]);
            let _ = request.extend_from_slice(&flush_timeout.to_le_bytes());
        }
        if params.mode.is_ertm() {
            let _ = request.extend_from_slice(&signal::encode_rfc_option(&params.ertm));
            let _ = request.extend_from_slice(&signal::encode_fcs_option(params.ertm.fcs));
        }

        self.send_request(
            conn_index,
            PendingKind::Configure(index),
            code::CONFIGURE_REQUEST,
            &request,
        )?;
        if let Some(channel) = self.channels[index].as_mut() {
            channel.local_cfg_sent = true;
            channel.deadline = Some(now.wrapping_add(self.rtx));
        }
        Ok(())
    }

    /// Sends the positive Configure Response for a peer request.
    ///
    /// A successful ERTM configuration must include the responder's
    /// Retransmission and Flow Control option; without it the peer cannot size
    /// its I-frames and may abandon the channel.
    fn send_configure_accept(
        &mut self,
        index: usize,
        conn_index: usize,
        identifier: u8,
    ) -> Result<(), Error> {
        let (remote_cid, local_mtu, params, remote_ertm) = {
            let Some(channel) = self.channels[index].as_ref() else {
                return Ok(());
            };
            let Some(remote_cid) = channel.remote_cid else {
                return Ok(());
            };
            (
                remote_cid,
                channel.local_mtu,
                channel.params,
                channel.remote_ertm,
            )
        };

        let mut options = Vec::<u8, 32>::new();
        if params.mode.is_ertm() {
            let _ = options.extend_from_slice(&[option::MTU, 2]);
            let _ = options.extend_from_slice(&local_mtu.to_le_bytes());
            let mut ertm = params.ertm;
            if let Some(remote) = remote_ertm {
                // A positive response may not exceed the parameters the peer
                // offered in its request.
                ertm.tx_window = ertm.tx_window.min(remote.tx_window);
                ertm.mps = ertm.mps.min(remote.mps);
                ertm.fcs |= remote.fcs;
            }
            let _ = options.extend_from_slice(&signal::encode_rfc_option(&ertm));
            let _ = options.extend_from_slice(&signal::encode_fcs_option(ertm.fcs));
        }

        let response = configure_response_data(remote_cid, config_result::SUCCESS, &options);
        self.send_response(conn_index, identifier, code::CONFIGURE_RESPONSE, &response)
    }

    fn try_open(&mut self, index: usize, effects: &mut Effects) {
        let Some(channel) = self.channels[index].as_ref() else {
            return;
        };
        if channel.state != ChannelState::Config
            || !channel.local_cfg_sent
            || !channel.local_cfg_rsp_received
            || !channel.remote_cfg_received
            || !channel.remote_cfg_rsp_sent
            || channel.remote_mode != Some(channel.mode)
        {
            return;
        }

        let handle = channel.handle;
        let local_cid = channel.local_cid;
        let psm = channel.psm;
        let owner = channel.owner;
        let direction = channel.direction;
        let mtu = channel.remote_mtu.unwrap_or(DEFAULT_MTU);
        let mode = channel.mode;
        let params = channel.params;
        let remote_ertm = channel.remote_ertm;
        info!("l2cap", "channel opened", |line| {
            line.u16("handle", handle.raw());
            line.u16("cid", local_cid);
            line.u16("psm", psm);
            line.text(match direction {
                ChannelDirection::Outbound => "outbound",
                ChannelDirection::Inbound => "inbound",
            });
        });

        if let Some(channel) = self.channels[index].as_mut() {
            channel.state = ChannelState::Open;
            channel.deadline = None;
            if mode.is_ertm()
                && let Some(remote) = remote_ertm
            {
                channel.ertm = Some(ErtmChannel::new(&params.ertm, &remote));
            }
        }

        emit(
            effects,
            L2capEvent::ChannelOpened {
                handle,
                cid: ChannelId::from_raw(local_cid),
                psm,
                mtu,
                direction,
                owner,
            },
        );
    }

    fn remove_channel(&mut self, index: usize, reason: Status, effects: &mut Effects) {
        let Some(channel) = self.channels[index].take() else {
            return;
        };

        if let Some(conn_index) = self.connection_index(channel.handle)
            && let Some(conn) = self.connections[conn_index].as_mut()
        {
            if conn
                .pending
                .is_some_and(|pending| pending.kind.channel() == index)
            {
                conn.pending = None;
            }
            if conn.tx_active.is_some_and(|active| match active.source {
                TxSource::Channel(active_index) => active_index == index,
                TxSource::Ertm {
                    index: active_index,
                    ..
                } => active_index == index,
                TxSource::Signal => false,
            }) {
                conn.tx_active = None;
            }

            let active_signal = conn
                .tx_active
                .is_some_and(|active| active.source == TxSource::Signal);
            let active_removed = active_signal
                && conn
                    .signal_tx
                    .front()
                    .is_some_and(|pdu| pdu.channel == Some(index));
            if active_removed {
                conn.tx_active = None;
            }

            let mut kept = Deque::new();
            while let Some(pdu) = conn.signal_tx.pop_front() {
                if pdu.channel != Some(index) {
                    let _ = kept.push_back(pdu);
                }
            }
            conn.signal_tx = kept;
        }

        info!(
            "l2cap",
            "channel closed",
            u16("handle", channel.handle.raw()),
            u16("cid", channel.local_cid),
            u8("reason", reason.raw())
        );

        if let Some(ertm) = channel.ertm.as_ref() {
            self.removed_ertm.accumulate(ertm.counters());
        }

        emit(
            effects,
            L2capEvent::ChannelClosed {
                handle: channel.handle,
                cid: ChannelId::from_raw(channel.local_cid),
                reason,
                owner: channel.owner,
            },
        );
    }

    // ---- signaling ingress ----

    fn process_signaling(
        &mut self,
        conn_index: usize,
        pdu: &[u8],
        now: Instant,
        effects: &mut Effects,
    ) -> Result<(), Error> {
        for command in CommandIter::new(pdu) {
            self.handle_command(conn_index, command?, now, effects)?;
        }
        Ok(())
    }

    fn handle_command(
        &mut self,
        conn_index: usize,
        command: Command<'_>,
        now: Instant,
        effects: &mut Effects,
    ) -> Result<(), Error> {
        match command.code {
            code::CONNECTION_REQUEST => {
                self.handle_connection_request(conn_index, command, now, effects)
            }
            code::CONNECTION_RESPONSE => {
                self.handle_connection_response(conn_index, command, now, effects)
            }
            code::CONFIGURE_REQUEST => {
                self.handle_configure_request(conn_index, command, now, effects)
            }
            code::CONFIGURE_RESPONSE => {
                self.handle_configure_response(conn_index, command, now, effects)
            }
            code::DISCONNECTION_REQUEST => {
                self.handle_disconnection_request(conn_index, command, now, effects)
            }
            code::DISCONNECTION_RESPONSE => {
                self.handle_disconnection_response(conn_index, command, now, effects)
            }
            code::ECHO_REQUEST => {
                self.send_response(
                    conn_index,
                    command.identifier,
                    code::ECHO_RESPONSE,
                    command.data,
                )?;
                Ok(())
            }
            code::ECHO_RESPONSE => Ok(()),
            code::INFORMATION_REQUEST => self.handle_information_request(conn_index, command),
            code::COMMAND_REJECT => {
                self.handle_command_reject(conn_index, command, now, effects);
                Ok(())
            }
            _ => {
                let reject = signal::reject_reason::NOT_UNDERSTOOD.to_le_bytes();
                self.send_response(
                    conn_index,
                    command.identifier,
                    code::COMMAND_REJECT,
                    &reject,
                )?;
                Ok(())
            }
        }
    }

    fn handle_connection_request(
        &mut self,
        conn_index: usize,
        command: Command<'_>,
        now: Instant,
        effects: &mut Effects,
    ) -> Result<(), Error> {
        if command.data.len() != 4 {
            return self.send_command_reject(
                conn_index,
                command.identifier,
                signal::reject_reason::NOT_UNDERSTOOD,
            );
        }
        let mut data = Reader::new(command.data);
        let psm = data.le_u16()?;
        let source_cid = data.le_u16()?;
        let (handle, security) = {
            let connection = self.connections[conn_index]
                .as_ref()
                .ok_or(Error::NotFound)?;
            (connection.handle, connection.security)
        };
        let policy = self.psm_policy(psm);

        let reject = if !Self::valid_psm(psm) || policy.is_none() {
            Some(ConnectionResult::PsmNotSupported)
        } else if ChannelId::new(source_cid).is_none() {
            Some(ConnectionResult::InvalidSourceCid)
        } else if self
            .channels
            .iter()
            .flatten()
            .any(|channel| channel.handle == handle && channel.remote_cid == Some(source_cid))
        {
            Some(ConnectionResult::SourceCidAlreadyAllocated)
        } else if !self.has_free_channel_slot() {
            Some(ConnectionResult::NoResourcesAvailable)
        } else {
            None
        };

        if let Some(result) = reject {
            warn!("l2cap", "connection rejected", |line| {
                line.u16("psm", psm);
                line.text(match result {
                    ConnectionResult::PsmNotSupported => "psm not registered",
                    ConnectionResult::InvalidSourceCid => "invalid source cid",
                    ConnectionResult::SourceCidAlreadyAllocated => "source cid in use",
                    ConnectionResult::NoResourcesAvailable => "no channel slot",
                    _ => "rejected",
                });
            });
            let response = response_data(0, source_cid, result.as_raw(), 0);
            self.send_response(
                conn_index,
                command.identifier,
                code::CONNECTION_RESPONSE,
                &response,
            )?;
            return Ok(());
        }

        let policy = policy.ok_or(Error::InvalidParameter)?;
        let owner = self.psm_owner(psm);
        let authorization_blocks_auto_accept = policy.auto_accept && policy.security.authorization;
        if !policy.security.is_satisfied_by(security) || authorization_blocks_auto_accept {
            info!(
                "l2cap",
                "connection blocked by security",
                u16("handle", handle.raw()),
                u16("psm", psm)
            );
            emit(
                effects,
                L2capEvent::SecurityRequired {
                    handle,
                    psm,
                    requirements: policy.security,
                    owner,
                },
            );
            let response =
                response_data(0, source_cid, ConnectionResult::SecurityBlock.as_raw(), 0);
            self.send_response(
                conn_index,
                command.identifier,
                code::CONNECTION_RESPONSE,
                &response,
            )?;
            return Ok(());
        }

        let Some(channel_index) = self.free_channel_slot() else {
            let response = response_data(
                0,
                source_cid,
                ConnectionResult::NoResourcesAvailable.as_raw(),
                0,
            );
            self.send_response(
                conn_index,
                command.identifier,
                code::CONNECTION_RESPONSE,
                &response,
            )?;
            return Ok(());
        };
        let Some(local_cid) = self.allocate_cid() else {
            let response = response_data(
                0,
                source_cid,
                ConnectionResult::NoResourcesAvailable.as_raw(),
                0,
            );
            self.send_response(
                conn_index,
                command.identifier,
                code::CONNECTION_RESPONSE,
                &response,
            )?;
            return Ok(());
        };
        let local_mtu = self.clamp_mtu(policy.mtu);
        let params = L2capChannelParams::from_policy(policy, local_mtu);
        let deadline = now.wrapping_add(self.rtx);

        let mut channel = Channel::new(
            handle,
            local_cid,
            Some(source_cid),
            psm,
            owner,
            ChannelDirection::Inbound,
            ChannelState::WaitConnect,
            params,
            policy.accept_modes,
            Some(deadline),
        );
        channel.connect_request_id = Some(command.identifier);
        self.channels[channel_index] = Some(channel);

        debug!("l2cap", "connection request", |line| {
            line.u16("psm", psm);
            line.text(if policy.auto_accept {
                "auto-accepted"
            } else {
                "forwarded to application"
            });
        });

        if policy.auto_accept {
            let response =
                response_data(local_cid, source_cid, ConnectionResult::Success.as_raw(), 0);
            self.send_response(
                conn_index,
                command.identifier,
                code::CONNECTION_RESPONSE,
                &response,
            )?;

            if let Some(channel) = self.channels[channel_index].as_mut() {
                channel.state = ChannelState::Config;
                channel.deadline = Some(now.wrapping_add(self.rtx));
            }
            merge_effects(effects, self.start_next_configuration(conn_index, now));
        } else {
            emit(
                effects,
                L2capEvent::ChannelRequest {
                    handle,
                    cid: ChannelId::from_raw(local_cid),
                    psm,
                    owner,
                },
            );
        }

        Ok(())
    }

    fn handle_connection_response(
        &mut self,
        conn_index: usize,
        command: Command<'_>,
        now: Instant,
        effects: &mut Effects,
    ) -> Result<(), Error> {
        if command.data.len() < 8 {
            return self.send_command_reject(
                conn_index,
                command.identifier,
                signal::reject_reason::NOT_UNDERSTOOD,
            );
        }

        let mut data = Reader::new(command.data);
        let destination_cid = data.le_u16()?;
        let source_cid = data.le_u16()?;
        let result = data.le_u16()?;

        let Some(pending) = self.connections[conn_index]
            .as_ref()
            .and_then(|conn| conn.pending)
        else {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            return Ok(());
        };
        if pending.identifier != command.identifier {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            return Ok(());
        }
        let PendingKind::Connect(index) = pending.kind else {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            return Ok(());
        };

        if result == ConnectionResult::Pending.as_raw() {
            if let Some(channel) = self.channels[index].as_mut() {
                channel.deadline = Some(now.wrapping_add(self.rtx));
            }
            return Ok(());
        }

        self.connections[conn_index]
            .as_mut()
            .ok_or(Error::NotFound)?
            .pending = None;

        if result != ConnectionResult::Success.as_raw() {
            warn!(
                "l2cap",
                "outbound connection refused",
                u16(
                    "cid",
                    self.channels[index].as_ref().map_or(0, |c| c.local_cid),
                )
            );
            let reason = ConnectionResult::from_raw(result)
                .map(ConnectionResult::status)
                .unwrap_or(Status::UNSPECIFIED_ERROR);
            self.remove_channel(index, reason, effects);
            merge_effects(effects, self.start_next_configuration(conn_index, now));
            return Ok(());
        }

        let Some(channel) = self.channels[index].as_mut() else {
            return Ok(());
        };
        if source_cid != channel.local_cid || ChannelId::new(destination_cid).is_none() {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            self.remove_channel(index, Status::HOST_PROTOCOL_ERROR, effects);
            merge_effects(effects, self.start_next_configuration(conn_index, now));
            return Ok(());
        }

        channel.remote_cid = Some(destination_cid);
        channel.state = ChannelState::Config;
        channel.local_cfg_sent = false;
        channel.local_cfg_rsp_received = false;
        channel.local_cfg_retried = false;
        channel.deferred_config_response = None;
        channel.remote_cfg_received = false;
        channel.remote_cfg_rsp_sent = false;
        channel.deadline = Some(now.wrapping_add(self.rtx));

        merge_effects(effects, self.start_next_configuration(conn_index, now));
        Ok(())
    }

    fn handle_configure_request(
        &mut self,
        conn_index: usize,
        command: Command<'_>,
        now: Instant,
        effects: &mut Effects,
    ) -> Result<(), Error> {
        if command.data.len() < 4 {
            return self.send_command_reject(
                conn_index,
                command.identifier,
                signal::reject_reason::NOT_UNDERSTOOD,
            );
        }
        let mut data = Reader::new(command.data);
        let destination_cid = data.le_u16()?;
        let _flags = data.le_u16()?;
        let handle = self.connections[conn_index]
            .as_ref()
            .ok_or(Error::NotFound)?
            .handle;

        let Some(index) = self.channel_index(destination_cid) else {
            return self.send_invalid_cid_reject(
                conn_index,
                command.identifier,
                destination_cid,
                0,
            );
        };
        let Some(channel) = self.channels[index].as_ref() else {
            return Ok(());
        };
        if channel.handle != handle
            || !matches!(channel.state, ChannelState::Config | ChannelState::Open)
        {
            return self.send_invalid_cid_reject(
                conn_index,
                command.identifier,
                destination_cid,
                0,
            );
        }
        // Configure Response Source CID is the requester's local CID, which is
        // this channel's remote CID.
        let remote_cid = channel.remote_cid.ok_or(Error::UnexpectedEvent)?;

        let parsed = match signal::parse_config_options(&command.data[4..]) {
            Ok(parsed) => parsed,
            Err(_) => {
                warn!(
                    "l2cap",
                    "configuration rejected",
                    text("malformed options; closing channel")
                );
                let response = configure_response_data(remote_cid, config_result::REJECTED, &[]);
                self.send_response(
                    conn_index,
                    command.identifier,
                    code::CONFIGURE_RESPONSE,
                    &response,
                )?;
                self.remove_channel(index, Status::HOST_PROTOCOL_ERROR, effects);
                return Ok(());
            }
        };

        if parsed.result != config_result::SUCCESS {
            if parsed.result == config_result::UNACCEPTABLE_PARAMETERS
                || parsed.result == config_result::UNKNOWN_OPTIONS
            {
                debug!("l2cap", "configuration kept pending", |line| {
                    line.text(if parsed.result == config_result::UNKNOWN_OPTIONS {
                        "unknown options; waiting for peer retry"
                    } else {
                        "unacceptable parameters; waiting for peer retry"
                    });
                });
            } else {
                warn!(
                    "l2cap",
                    "configuration failed",
                    text("peer refused; closing channel")
                );
            }
            let response = configure_response_data(remote_cid, parsed.result, &parsed.echo);
            self.send_response(
                conn_index,
                command.identifier,
                code::CONFIGURE_RESPONSE,
                &response,
            )?;
            if parsed.result == config_result::UNACCEPTABLE_PARAMETERS
                || parsed.result == config_result::UNKNOWN_OPTIONS
            {
                // The requester may retry with different parameters, so keep
                // the channel in the configuration state. The configuration
                // deadline still bounds it. "Unknown Options" is a soft
                // failure: peers send options this host does not implement and
                // expect to retry the request without them.
                return Ok(());
            }
            self.remove_channel(index, Status::INVALID_HCI_COMMAND_PARAMETERS, effects);
            merge_effects(effects, self.start_next_configuration(conn_index, now));
            return Ok(());
        }

        let (local_mode, state, direction, accept_modes, local_cfg_sent, deferred) = {
            let Some(channel) = self.channels[index].as_ref() else {
                return Ok(());
            };
            (
                channel.mode,
                channel.state,
                channel.direction,
                channel.accept_modes,
                channel.local_cfg_sent,
                channel.deferred_config_response.is_some(),
            )
        };
        let requested_mode = parsed.mode.unwrap_or(L2capMode::Basic);
        // The peer's MPS describes the largest I-frame payload *it* can
        // receive; it does not have to fit our channel buffer. Our own receive
        // limit is advertised separately in `local.mps`, and outbound frames
        // are additionally bounded by our MTU.

        if requested_mode != local_mode {
            // Follow the peer when the requested mode is allowed. Enhanced
            // Retransmission takes precedence over Basic, and a Basic request
            // only overrides a connection this side initiated. A responder
            // keeps its preferred mode, so two endpoints that prefer different
            // modes cannot keep swapping modes on every reconfiguration.
            //
            // A mode switch requires a replacement Configure Request. Send it
            // before answering the peer so the peer is still configuring when
            // it arrives: once the peer has our response it may open the
            // channel, and a Configure Request on an open channel is a
            // reconfiguration that many peers ignore or reject.
            let pending = self.connections[conn_index]
                .as_ref()
                .and_then(|conn| conn.pending);
            let signaling_free = pending.is_none();
            let pending_is_own_config = matches!(
                pending,
                Some(PendingRequest {
                    kind: PendingKind::Configure(pending_index),
                    ..
                }) if pending_index == index
            );
            // Requests may cross on the wire: both sides send a Configure
            // Request before seeing the other's. If our outstanding request
            // asks for ERTM while the peer asks for Basic, following the Basic
            // request here and the ERTM request there leaves the two sides on
            // different modes, each waiting for a response that carries the
            // other mode. Keep ERTM until our own request is answered; the
            // peer follows the ERTM request instead.
            let own_ertm_request_outstanding =
                local_mode.is_ertm() && local_cfg_sent && pending_is_own_config;
            let may_switch = state == ChannelState::Config
                && !deferred
                && accept_modes.contains(requested_mode)
                && (requested_mode.is_ertm()
                    || (direction == ChannelDirection::Outbound && !own_ertm_request_outstanding));
            if may_switch {
                if let Some(channel) = self.channels[index].as_mut() {
                    let mut params = channel.params;
                    params.mode = requested_mode;
                    if requested_mode.is_ertm() {
                        // The flush timeout option belongs to Basic mode.
                        params.flush_timeout = None;
                    }
                    channel.set_params(params);
                    channel.local_cfg_sent = false;
                    channel.local_cfg_rsp_received = false;
                    channel.local_cfg_retried = true;
                    channel.remote_mtu = Some(parsed.mtu.unwrap_or(DEFAULT_MTU));
                    channel.remote_mode = Some(requested_mode);
                    channel.remote_ertm = if requested_mode.is_ertm() {
                        parsed.ertm
                    } else {
                        None
                    };
                    channel.remote_cfg_received = true;
                    channel.remote_cfg_rsp_sent = false;
                    channel.deadline = Some(now.wrapping_add(self.rtx));
                }

                debug!("l2cap", "follower mode switch", |line| {
                    line.text(if requested_mode.is_ertm() {
                        "following peer into ertm"
                    } else {
                        "following peer into basic"
                    });
                });
                if signaling_free {
                    self.send_configure_request(index, conn_index, now)?;
                    self.send_configure_accept(index, conn_index, command.identifier)?;
                    if let Some(channel) = self.channels[index].as_mut() {
                        channel.remote_cfg_rsp_sent = true;
                    }
                    self.try_open(index, effects);
                } else {
                    // The connection's single outstanding signaling request
                    // belongs either to this channel or to a sibling. Either
                    // way the replacement request cannot be sent yet. Hold the
                    // response until the signaling channel is free again, then
                    // send the replacement before answering the peer.
                    if let Some(channel) = self.channels[index].as_mut() {
                        channel.deferred_config_response = Some(command.identifier);
                    }
                    debug!(
                        "l2cap",
                        "configuration response deferred",
                        text("waiting for the signaling channel")
                    );
                }
                return Ok(());
            }

            debug!(
                "l2cap",
                "mode not acceptable",
                text("keeping local preference; peer may retry")
            );
            let mut echo = Vec::<u8, 11>::new();
            if let Some(rfc) = parsed.rfc_bytes {
                let _ = echo.extend_from_slice(&rfc);
            }
            let response =
                configure_response_data(remote_cid, config_result::UNACCEPTABLE_PARAMETERS, &echo);
            self.send_response(
                conn_index,
                command.identifier,
                code::CONFIGURE_RESPONSE,
                &response,
            )?;
            // The requester may retry with different parameters; do not tear
            // the channel down. The configuration deadline still bounds it.
            return Ok(());
        }

        let remote_ertm = if requested_mode.is_ertm() {
            parsed.ertm
        } else {
            None
        };
        if let Some(channel) = self.channels[index].as_mut() {
            channel.remote_mtu = Some(parsed.mtu.unwrap_or(DEFAULT_MTU));
            channel.remote_mode = Some(requested_mode);
            channel.remote_ertm = remote_ertm;
            channel.remote_cfg_received = true;
        }
        self.send_configure_accept(index, conn_index, command.identifier)?;
        if let Some(channel) = self.channels[index].as_mut() {
            channel.remote_cfg_rsp_sent = true;
        }
        self.try_open(index, effects);

        Ok(())
    }

    fn handle_configure_response(
        &mut self,
        conn_index: usize,
        command: Command<'_>,
        now: Instant,
        effects: &mut Effects,
    ) -> Result<(), Error> {
        if command.data.len() < 6 {
            return self.send_command_reject(
                conn_index,
                command.identifier,
                signal::reject_reason::NOT_UNDERSTOOD,
            );
        }

        let mut data = Reader::new(command.data);
        let source_cid = data.le_u16()?;
        let _flags = data.le_u16()?;
        let result = data.le_u16()?;

        let Some(pending) = self.connections[conn_index]
            .as_ref()
            .and_then(|conn| conn.pending)
        else {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            return Ok(());
        };
        if pending.identifier != command.identifier {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            return Ok(());
        }
        let PendingKind::Configure(index) = pending.kind else {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            return Ok(());
        };

        if self.channels[index]
            .as_ref()
            .is_none_or(|channel| channel.local_cid != source_cid)
        {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            self.connections[conn_index]
                .as_mut()
                .ok_or(Error::NotFound)?
                .pending = None;
            self.remove_channel(index, Status::HOST_PROTOCOL_ERROR, effects);
            merge_effects(effects, self.start_next_configuration(conn_index, now));
            return Ok(());
        }

        self.connections[conn_index]
            .as_mut()
            .ok_or(Error::NotFound)?
            .pending = None;

        // The peer asked for another mode while our previous Configure Request
        // was still outstanding. Its response describes the old mode, so ignore
        // the result and finish the renegotiation: send the replacement request
        // first, then answer the peer while it is still configuring.
        let deferred = self.channels[index]
            .as_ref()
            .and_then(|channel| channel.deferred_config_response);
        if let Some(identifier) = deferred {
            if let Some(channel) = self.channels[index].as_mut() {
                channel.deferred_config_response = None;
            }
            self.send_configure_request(index, conn_index, now)?;
            self.send_configure_accept(index, conn_index, identifier)?;
            if let Some(channel) = self.channels[index].as_mut() {
                channel.remote_cfg_rsp_sent = true;
            }
            self.try_open(index, effects);
            return Ok(());
        }

        if result == config_result::SUCCESS {
            if let Some(channel) = self.channels[index].as_mut() {
                channel.local_cfg_rsp_received = true;
            }
            self.try_open(index, effects);
        } else if result == config_result::UNACCEPTABLE_PARAMETERS
            && self.retry_configuration_in_other_mode(index, now)
        {
            debug!(
                "l2cap",
                "configuration retried in other mode",
                u16("cid", source_cid)
            );
        } else if result == config_result::UNACCEPTABLE_PARAMETERS
            && self.retry_configuration_in_other_mode(index, now)
        {
            // The peer refused our parameters. Basic mode is mandatory, so an
            // ERTM preference can always retreat to it; the reverse switch
            // covers a peer that only accepts Enhanced Retransmission mode.
        } else if result == config_result::UNACCEPTABLE_PARAMETERS
            && self.restart_configuration(index, now)
        {
            // The other mode is not acceptable to this channel. The rejection
            // may still be an ordering artifact: the peer may have refused
            // while its own request was outstanding, and accepts the same
            // parameters once that transaction completes. Retry once before
            // giving up; the configuration deadline still bounds the channel.
            debug!("l2cap", "configuration restarted", u16("cid", source_cid));
        } else {
            warn!(
                "l2cap",
                "configuration failed",
                u16("cid", source_cid),
                text("retries exhausted; closing channel")
            );
            self.remove_channel(index, Status::INVALID_HCI_COMMAND_PARAMETERS, effects);
        }

        merge_effects(effects, self.start_next_configuration(conn_index, now));
        Ok(())
    }

    /// Switches a rejected channel to its other accepted mode and re-queues its
    /// Configure Request.
    ///
    /// Returns whether the retry was started. A channel is retried at most
    /// once, and only when [`L2capChannelParams::accept_modes`] contains the
    /// other mode. The peer must not already have declared a different receive
    /// mode: a symmetric channel could not open in a third mode.
    fn retry_configuration_in_other_mode(&mut self, index: usize, now: Instant) -> bool {
        let Some(channel) = self.channels[index].as_mut() else {
            return false;
        };
        if channel.local_cfg_retried || channel.state != ChannelState::Config {
            return false;
        }
        let other = match channel.mode {
            L2capMode::Basic => L2capMode::EnhancedRetransmission,
            L2capMode::EnhancedRetransmission => L2capMode::Basic,
        };
        if !channel.params.accept_modes.contains(other)
            || channel.remote_mode.is_some_and(|mode| mode != other)
        {
            return false;
        }
        let mut params = channel.params;
        params.mode = other;
        if other.is_ertm() {
            params.flush_timeout = None;
        }
        channel.set_params(params);
        channel.local_cfg_sent = false;
        channel.local_cfg_rsp_received = false;
        channel.local_cfg_retried = true;
        channel.deadline = Some(now.wrapping_add(self.rtx));
        true
    }

    /// Re-queues the same Configure Request after an `Unacceptable Parameters`
    /// response, when switching modes is not possible.
    ///
    /// Returns whether the retry was started. A channel is restarted at most
    /// once; the configuration deadline bounds a peer that keeps rejecting the
    /// same parameters.
    fn restart_configuration(&mut self, index: usize, now: Instant) -> bool {
        let Some(channel) = self.channels[index].as_mut() else {
            return false;
        };
        if channel.local_cfg_retried || channel.state != ChannelState::Config {
            return false;
        }
        channel.local_cfg_sent = false;
        channel.local_cfg_rsp_received = false;
        channel.local_cfg_retried = true;
        channel.deadline = Some(now.wrapping_add(self.rtx));
        true
    }

    fn handle_disconnection_request(
        &mut self,
        conn_index: usize,
        command: Command<'_>,
        now: Instant,
        effects: &mut Effects,
    ) -> Result<(), Error> {
        if command.data.len() != 4 {
            return self.send_command_reject(
                conn_index,
                command.identifier,
                signal::reject_reason::NOT_UNDERSTOOD,
            );
        }
        let mut data = Reader::new(command.data);
        let destination_cid = data.le_u16()?;
        let source_cid = data.le_u16()?;
        let handle = self.connections[conn_index]
            .as_ref()
            .ok_or(Error::NotFound)?
            .handle;

        let Some(index) = self.channel_index(destination_cid) else {
            return self.send_invalid_cid_reject(
                conn_index,
                command.identifier,
                destination_cid,
                source_cid,
            );
        };
        let Some(channel) = self.channels[index].as_ref() else {
            return Ok(());
        };
        if channel.handle != handle {
            return self.send_invalid_cid_reject(
                conn_index,
                command.identifier,
                destination_cid,
                source_cid,
            );
        }
        let local_cid = channel.local_cid;

        let response = disconnection_data(local_cid, source_cid);
        self.send_response(
            conn_index,
            command.identifier,
            code::DISCONNECTION_RESPONSE,
            &response,
        )?;
        self.remove_channel(index, Status::SUCCESS, effects);
        merge_effects(effects, self.start_next_configuration(conn_index, now));
        Ok(())
    }

    fn handle_disconnection_response(
        &mut self,
        conn_index: usize,
        command: Command<'_>,
        now: Instant,
        effects: &mut Effects,
    ) -> Result<(), Error> {
        if command.data.len() != 4 {
            return self.send_command_reject(
                conn_index,
                command.identifier,
                signal::reject_reason::NOT_UNDERSTOOD,
            );
        }

        let Some(pending) = self.connections[conn_index]
            .as_ref()
            .and_then(|conn| conn.pending)
        else {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            return Ok(());
        };
        if pending.identifier != command.identifier {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            return Ok(());
        }
        let PendingKind::Disconnect(index) = pending.kind else {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            return Ok(());
        };

        self.connections[conn_index]
            .as_mut()
            .ok_or(Error::NotFound)?
            .pending = None;
        self.remove_channel(index, Status::SUCCESS, effects);
        merge_effects(effects, self.start_next_configuration(conn_index, now));
        Ok(())
    }

    fn handle_information_request(
        &mut self,
        conn_index: usize,
        command: Command<'_>,
    ) -> Result<(), Error> {
        if command.data.len() != 2 {
            return self.send_command_reject(
                conn_index,
                command.identifier,
                signal::reject_reason::NOT_UNDERSTOOD,
            );
        }
        let info_type_value = Reader::new(command.data).le_u16()?;

        let mut response = Vec::<u8, 12>::new();
        let _ = response.extend_from_slice(&info_type_value.to_le_bytes());
        match info_type_value {
            info_type::EXTENDED_FEATURES => {
                let _ = response.extend_from_slice(&info_result::SUCCESS.to_le_bytes());
                let _ = response.extend_from_slice(&extended_features::SUPPORTED.to_le_bytes());
            }
            info_type::FIXED_CHANNELS_SUPPORTED => {
                let _ = response.extend_from_slice(&info_result::SUCCESS.to_le_bytes());
                // Bit 0: the signaling channel. Fixed Channels Supported is a
                // 64-bit mask.
                let _ = response.extend_from_slice(&1u64.to_le_bytes());
            }
            _ => {
                let _ = response.extend_from_slice(&info_result::NOT_SUPPORTED.to_le_bytes());
            }
        }

        self.send_response(
            conn_index,
            command.identifier,
            code::INFORMATION_RESPONSE,
            &response,
        )
    }

    fn handle_command_reject(
        &mut self,
        conn_index: usize,
        command: Command<'_>,
        now: Instant,
        effects: &mut Effects,
    ) {
        let Some(pending) = self.connections[conn_index]
            .as_ref()
            .and_then(|conn| conn.pending)
        else {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            return;
        };
        if pending.identifier != command.identifier {
            self.protocol_errors = self.protocol_errors.saturating_add(1);
            return;
        }

        warn!(
            "l2cap",
            "signaling rejected",
            u16(
                "cid",
                self.channels[pending.kind.channel()]
                    .as_ref()
                    .map_or(0, |channel| channel.local_cid),
            ),
            text("closing channel")
        );
        self.connections[conn_index]
            .as_mut()
            .expect("connection still exists")
            .pending = None;
        self.remove_channel(pending.kind.channel(), Status::UNSUPPORTED_FEATURE, effects);
        merge_effects(effects, self.start_next_configuration(conn_index, now));
    }

    fn send_command_reject(
        &mut self,
        conn_index: usize,
        identifier: u8,
        reason: u16,
    ) -> Result<(), Error> {
        self.send_response(
            conn_index,
            identifier,
            code::COMMAND_REJECT,
            &reason.to_le_bytes(),
        )
    }

    /// Sends a Command Reject for an invalid CID. The reason-specific payload
    /// echoes the rejected request's destination and source CIDs.
    fn send_invalid_cid_reject(
        &mut self,
        conn_index: usize,
        identifier: u8,
        destination_cid: u16,
        source_cid: u16,
    ) -> Result<(), Error> {
        let mut data = [0u8; 6];
        data[..2].copy_from_slice(&signal::reject_reason::INVALID_CID_IN_REQUEST.to_le_bytes());
        data[2..4].copy_from_slice(&destination_cid.to_le_bytes());
        data[4..6].copy_from_slice(&source_cid.to_le_bytes());
        self.send_response(conn_index, identifier, code::COMMAND_REJECT, &data)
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

fn disconnection_data(destination_cid: u16, source_cid: u16) -> [u8; 4] {
    let destination = destination_cid.to_le_bytes();
    let source = source_cid.to_le_bytes();
    [destination[0], destination[1], source[0], source[1]]
}

/// Writes the `offset`-relative slice of `header` followed by `payload` into
/// `out`.
///
/// `out` is one ACL fragment, so the two runs are copied with `copy_from_slice`
/// instead of the per-octet loop the fragment framing used to need. The caller
/// guarantees `offset` is within `header.len() + payload.len()` and that `out`
/// is at most the remaining length.
fn write_pdu(out: &mut [u8], header: &[u8; 4], payload: &[u8], offset: usize) {
    let end = offset + out.len();
    let header_len = header.len();
    let mut written = 0;
    if offset < header_len {
        let take = (header_len - offset).min(out.len());
        out[..take].copy_from_slice(&header[offset..offset + take]);
        written = take;
    }
    if end > header_len {
        let payload_start = offset.max(header_len) - header_len;
        let count = end - offset.max(header_len);
        out[written..written + count]
            .copy_from_slice(&payload[payload_start..payload_start + count]);
    }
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
    fn psm_owner_round_trips_and_survives_a_policy_update() {
        let mut state = L2capState::<2, 4, 64>::new(Duration::from_millis(100));
        state
            .register_psm(0x1001, PsmPolicy::accepting(MIN_MTU))
            .unwrap();
        assert_eq!(state.psm_owner(0x1001), OwnerId::UNOWNED);

        state.set_psm_owner(0x1001, OwnerId::new(3)).unwrap();
        assert_eq!(state.psm_owner(0x1001), OwnerId::new(3));

        // Re-registering the policy keeps the routing assignment.
        state
            .register_psm(0x1001, PsmPolicy::accepting(MIN_MTU))
            .unwrap();
        assert_eq!(state.psm_owner(0x1001), OwnerId::new(3));

        assert_eq!(
            state.set_psm_owner(0x1003, OwnerId::new(1)),
            Err(Error::NotFound)
        );
    }
}
