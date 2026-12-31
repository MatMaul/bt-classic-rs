//! The PAN/BNEP facade.

use bt_classic_core::{
    ChannelDirection, ChannelId, ConnectionResult, CoreEventHandler, DefaultHost, Event, HostOps,
    L2capAction, L2capEvent, LinkEvent, Listening, OwnerId, Psm, Registrar, SdpEvent,
    SecurityState, Timeline, sdp::SDP_PSM, sdp::SdpProbe, sdp::SdpProbeOutcome,
};
use bt_core::collections::{Deque, Vec};
use bt_core::{BdAddr, ConnHandle, Error as CoreError, Instant, Status, warn};

use crate::bnep::{
    self, ControlMessage, EthernetFrame, FilterResponse, MacAddr, MulticastRange, NetTypeRange,
    Packet, PanRole, SetupResponse,
};
use crate::common::{OutMessage, QueuedAction, QueuedEvent};
use crate::error::Error;
use crate::profile::{PanConfig, PanEvent, PanState};
use crate::sdp::{self as pan_sdp, RecordInfo};

struct Link<const FILTERS: usize> {
    handle: ConnHandle,
    addr: Option<BdAddr>,
    state: PanState,
    connect_requested: bool,
    security: SecurityState,
    awaiting_security: bool,
    cid: Option<ChannelId>,
    mtu: u16,
    discovery: SdpProbe<RecordInfo>,
    info: Option<RecordInfo>,
    peer_role: Option<PanRole>,
    awaiting_setup_response: bool,
    connected_emitted: bool,
    disconnect_after_out: bool,
    peer_net_type_filters: Vec<NetTypeRange, FILTERS>,
    peer_multicast_filters: Vec<MulticastRange, FILTERS>,
    deadline: Option<Instant>,
}

impl<const FILTERS: usize> Link<FILTERS> {
    fn new(handle: ConnHandle, _config: &PanConfig) -> Self {
        Self {
            handle,
            addr: None,
            state: PanState::WaitingForLink,
            connect_requested: false,
            security: SecurityState::NONE,
            awaiting_security: false,
            cid: None,
            mtu: 0,
            discovery: pan_sdp::discovery().with_max_bytes(_config.sdp_max_bytes),
            info: None,
            peer_role: None,
            awaiting_setup_response: false,
            connected_emitted: false,
            disconnect_after_out: false,
            peer_net_type_filters: Vec::new(),
            peer_multicast_filters: Vec::new(),
            deadline: None,
        }
    }

    fn reset_connection(&mut self) {
        self.cid = None;
        self.mtu = 0;
        self.state = PanState::Idle;
        self.awaiting_setup_response = false;
        self.connected_emitted = false;
        self.disconnect_after_out = false;
        self.deadline = None;
        self.peer_role = None;
        self.peer_net_type_filters.clear();
        self.peer_multicast_filters.clear();
    }

    fn allows_net_type(&self, protocol: u16) -> bool {
        self.peer_net_type_filters.is_empty()
            || self
                .peer_net_type_filters
                .iter()
                .any(|range| range.contains(protocol))
    }

    fn allows_multicast(&self, address: MacAddr) -> bool {
        self.peer_multicast_filters.is_empty()
            || self
                .peer_multicast_filters
                .iter()
                .any(|range| range.contains(address))
    }

    fn set_deadline(&mut self, now: Instant, timeout: bt_core::Duration) {
        self.deadline = Some(now.wrapping_add(timeout));
    }
}

/// A sans-IO Personal Area Networking (PAN/BNEP) facade.
///
/// `LINKS` bounds the number of tracked ACL links, `BUFFER` bounds one BNEP
/// packet (incoming or outgoing), and `ACTIONS`, `EVENTS`, `OUT`, and `FILTERS`
/// bound the queued actions, application events, outgoing packets, and filter
/// ranges per link.
///
/// A link that comes up while all `LINKS` entries are taken gets one when it uses
/// PAN after another link went down. The facade remembers the address and the
/// security of as many such links as `DefaultHost` can have.
pub struct Pan<
    const LINKS: usize = 4,
    const BUFFER: usize = 1691,
    const ACTIONS: usize = 8,
    const EVENTS: usize = 8,
    const OUT: usize = 4,
    const FILTERS: usize = 8,
> {
    config: PanConfig,
    links: Vec<Link<FILTERS>, LINKS>,
    /// Links that came up while `links` was full.
    other_links: Vec<(ConnHandle, BdAddr, SecurityState), { DefaultHost::CONNECTION_CAPACITY }>,
    actions: Deque<QueuedAction, ACTIONS>,
    events: Deque<QueuedEvent<BUFFER>, EVENTS>,
    out: Deque<OutMessage<BUFFER>, OUT>,
    current_out: Option<OutMessage<BUFFER>>,
    current_event: Option<QueuedEvent<BUFFER>>,
    now: Instant,
    listening: bool,
    local_addr: BdAddr,
    events_dropped: u32,
    protocol_errors: u32,
}

impl<
    const LINKS: usize,
    const BUFFER: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
    const FILTERS: usize,
> bt_classic_core::ActionSource for Pan<LINKS, BUFFER, ACTIONS, EVENTS, OUT, FILTERS>
{
    type Action<'a>
        = L2capAction<'a>
    where
        Self: 'a;

    fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        Pan::poll_action(self)
    }
}

impl<
    const LINKS: usize,
    const BUFFER: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
    const FILTERS: usize,
> Pan<LINKS, BUFFER, ACTIONS, EVENTS, OUT, FILTERS>
{
    /// Creates a PAN facade with the given configuration.
    pub fn new(config: PanConfig) -> Result<Self, Error> {
        config.validate()?;
        if BUFFER < bnep::GENERAL_HEADER_LEN {
            return Err(Error::InvalidParameter);
        }
        Ok(Self {
            config,
            links: Vec::new(),
            other_links: Vec::new(),
            actions: Deque::new(),
            events: Deque::new(),
            out: Deque::new(),
            current_out: None,
            current_event: None,
            now: Instant::ZERO,
            listening: false,
            local_addr: BdAddr::NULL,
            events_dropped: 0,
            protocol_errors: 0,
        })
    }

    /// Returns the facade configuration.
    #[must_use]
    pub const fn config(&self) -> PanConfig {
        self.config
    }

    /// Registers the BNEP PSM with the configured channel policy.
    pub fn register_psms(
        &self,
        stack: &mut impl bt_classic_core::HostOps,
        owner: OwnerId,
    ) -> Result<(), CoreError> {
        stack.register_psm_for(Psm::BNEP, owner, self.config.psm_policy())
    }

    /// Starts accepting inbound BNEP channels.
    pub fn listen(&mut self, now: Instant) -> Result<(), Error> {
        self.now = now;
        self.listening = true;
        Ok(())
    }

    /// Returns whether the facade accepts inbound BNEP channels.
    #[must_use]
    pub const fn is_listening(&self) -> bool {
        self.listening
    }

    /// Returns the local BD_ADDR learned from [`Event::Ready`], if any.
    ///
    /// Compressed BNEP headers omit addresses that equal the link endpoints,
    /// so the facade needs both this address and the link's remote address to
    /// resolve them.
    #[must_use]
    pub fn local_addr(&self) -> Option<BdAddr> {
        (self.local_addr != BdAddr::NULL).then_some(self.local_addr)
    }

    /// Returns the number of tracked links.
    #[must_use]
    pub fn link_count(&self) -> usize {
        self.links.len()
    }

    /// Returns the state of `handle`.
    pub fn state(&self, handle: ConnHandle) -> Option<PanState> {
        self.link(handle).map(|link| link.state)
    }

    /// Returns whether `handle` has a ready BNEP channel.
    #[must_use]
    pub fn is_connected(&self, handle: ConnHandle) -> bool {
        self.link(handle)
            .is_some_and(|link| link.state == PanState::Connected)
    }

    /// Returns the peer role negotiated on `handle`.
    pub fn peer_role(&self, handle: ConnHandle) -> Option<PanRole> {
        self.link(handle).and_then(|link| link.peer_role)
    }

    /// Returns the local BNEP channel identifier on `handle`.
    pub fn channel_id(&self, handle: ConnHandle) -> Option<ChannelId> {
        self.link(handle).and_then(|link| link.cid)
    }

    /// Returns the parsed peer PAN service record on `handle`.
    pub fn record(&self, handle: ConnHandle) -> Option<RecordInfo> {
        self.link(handle).and_then(|link| link.info)
    }

    /// Returns the negotiated L2CAP MTU on `handle`.
    pub fn mtu(&self, handle: ConnHandle) -> Option<u16> {
        self.link(handle)
            .filter(|link| link.cid.is_some())
            .map(|link| link.mtu)
    }

    /// Returns the peer's network-type filter on `handle`.
    pub fn peer_net_type_filters(&self, handle: ConnHandle) -> Option<&[NetTypeRange]> {
        self.link(handle)
            .map(|link| link.peer_net_type_filters.as_slice())
    }

    /// Returns the peer's multicast filter on `handle`.
    pub fn peer_multicast_filters(&self, handle: ConnHandle) -> Option<&[MulticastRange]> {
        self.link(handle)
            .map(|link| link.peer_multicast_filters.as_slice())
    }

    /// Returns the number of events dropped because the queue was full.
    #[must_use]
    pub const fn events_dropped(&self) -> u32 {
        self.events_dropped
    }

    /// Returns the number of malformed BNEP packets observed.
    #[must_use]
    pub const fn protocol_errors(&self) -> u32 {
        self.protocol_errors
    }

    /// Returns whether no outgoing packet is queued.
    #[must_use]
    pub fn tx_is_empty(&self) -> bool {
        self.out.is_empty() && self.current_out.is_none()
    }

    // ---- Application commands -----------------------------------------

    /// Discovers the configured peer role on `handle` and opens a BNEP
    /// channel.
    ///
    /// The ACL link must already be established. If the link is not known yet,
    /// discovery starts when its `Connected` input arrives.
    pub fn connect(&mut self, now: Instant, handle: ConnHandle) -> Result<(), Error> {
        self.now = now;
        if !bnep::role_pair_allowed(self.config.peer_role, self.config.role) {
            return Err(Error::InvalidParameter);
        }
        let index = self.link_index_or_insert(handle)?;
        self.links[index].connect_requested = true;
        if !self.security_satisfied(index) {
            self.require_security(index);
            return Ok(());
        }
        if self.links[index].discovery.is_active()
            || self.links[index].connected_emitted
            || matches!(
                self.links[index].state,
                PanState::Discovering
                    | PanState::Connecting
                    | PanState::SettingUp
                    | PanState::Disconnecting
            )
        {
            return Ok(());
        }
        if self.links[index].info.is_some() {
            self.links[index].state = PanState::Connecting;
            return self.begin_connect(index);
        }
        self.begin_discovery(index)
    }

    /// Closes the BNEP channel on `handle`.
    pub fn disconnect(&mut self, now: Instant, handle: ConnHandle) -> Result<(), Error> {
        self.now = now;
        let index = self.link_index(handle).ok_or(Error::NotFound)?;
        if let Some(cid) = self.links[index].cid {
            self.links[index].state = PanState::Disconnecting;
            self.links[index].deadline = None;
            self.push_action(QueuedAction::L2capDisconnect(cid))
        } else {
            self.links[index].state = PanState::Idle;
            Ok(())
        }
    }

    /// Sends one Ethernet frame on the BNEP channel.
    ///
    /// The frame is encoded in general form. The peer's network-type and
    /// multicast filters are applied first; a filtered frame returns
    /// [`Error::Filtered`].
    pub fn send(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        frame: EthernetFrame<'_>,
    ) -> Result<(), Error> {
        self.now = now;
        let index = self.connected_index(handle)?;
        if !self.links[index].allows_net_type(frame.protocol) {
            return Err(Error::Filtered);
        }
        if frame.destination.is_multicast()
            && !self.links[index].allows_multicast(frame.destination)
        {
            return Err(Error::Filtered);
        }
        let cid = self.links[index].cid.ok_or(Error::UnexpectedState)?;
        if frame.encoded_len() > BUFFER {
            return Err(Error::NoResources);
        }
        let mut buffer = [0u8; BUFFER];
        let len = bnep::encode_ethernet(&frame, &mut buffer)?;
        self.queue_out(cid, &buffer[..len])
    }

    /// Asks the peer to filter the Ethernet protocol types it sends to us.
    pub fn set_net_type_filter(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        ranges: &[NetTypeRange],
    ) -> Result<(), Error> {
        self.now = now;
        let index = self.connected_index(handle)?;
        let cid = self.links[index].cid.ok_or(Error::UnexpectedState)?;
        let mut buffer = [0u8; BUFFER];
        let len = bnep::encode_filter_net_type_set(ranges, &mut buffer)?;
        self.queue_out(cid, &buffer[..len])
    }

    /// Asks the peer to filter the multicast addresses it sends to us.
    pub fn set_multicast_filter(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        ranges: &[MulticastRange],
    ) -> Result<(), Error> {
        self.now = now;
        let index = self.connected_index(handle)?;
        let cid = self.links[index].cid.ok_or(Error::UnexpectedState)?;
        let mut buffer = [0u8; BUFFER];
        let len = bnep::encode_filter_multicast_set(ranges, &mut buffer)?;
        self.queue_out(cid, &buffer[..len])
    }

    // ---- Core input ---------------------------------------------------

    /// Handles a core event.
    pub fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error> {
        self.now = now;
        if let Event::Ready { bd_addr, .. } = event {
            self.local_addr = *bd_addr;
            return Ok(());
        }
        if let Some(link) = event.link() {
            return match link {
                LinkEvent::Connected { handle, addr } => self.on_connected(handle, addr),
                LinkEvent::Disconnected { handle, reason } => self.on_disconnected(handle, reason),
                LinkEvent::SecurityState { handle, state } => self.on_security(handle, state),
                LinkEvent::SecurityRequired {
                    handle,
                    requirements,
                } => {
                    if let Some(index) = self.link_index(handle) {
                        self.links[index].awaiting_security = true;
                    }
                    self.emit(QueuedEvent::SecurityRequired {
                        handle,
                        requirements,
                    });
                    Ok(())
                }
            };
        }
        if let Some(l2cap) = event.l2cap() {
            return match l2cap {
                L2capEvent::Request { handle, cid, psm } => {
                    self.on_channel_request(handle, cid, psm)
                }
                L2capEvent::Opened {
                    handle,
                    cid,
                    psm,
                    mtu,
                    direction,
                } => self.on_channel_opened(handle, cid, psm, mtu, direction),
                L2capEvent::Data { cid, data, .. } => self.on_data(cid, data),
                L2capEvent::Closed {
                    handle,
                    cid,
                    psm,
                    direction,
                    reason,
                } => self.on_channel_closed(handle, cid, psm, direction, reason),
                L2capEvent::TxReady { .. } => Ok(()),
            };
        }
        let Some(sdp) = event.sdp() else {
            return Ok(());
        };
        let handle = match sdp {
            SdpEvent::ServiceRecord { handle, .. }
            | SdpEvent::Complete { handle, .. }
            | SdpEvent::More { handle }
            | SdpEvent::Error { handle, .. } => handle,
        };
        let Some(index) = self.link_index(handle) else {
            return Ok(());
        };
        match sdp {
            SdpEvent::ServiceRecord { .. } => {
                if let Ok(SdpProbeOutcome::Record { info, .. }) =
                    self.links[index].discovery.handle_event(event)
                    && let Some(info) = info
                {
                    self.links[index].info = Some(info);
                }
                Ok(())
            }
            SdpEvent::More { .. } => {
                let _ = self.links[index].discovery.handle_event(event);
                self.drain_sdp(index)
            }
            SdpEvent::Complete { .. } => {
                let result = self.links[index].discovery.handle_event(event);
                self.drain_sdp(index)?;
                match result {
                    Ok(SdpProbeOutcome::Complete { info, .. }) => {
                        self.links[index].info = Some(info);
                        self.begin_connect(index)
                    }
                    Ok(_) => Ok(()),
                    Err(error) => {
                        let error = Error::from(error);
                        self.links[index].state = PanState::Idle;
                        self.links[index].deadline = None;
                        self.emit(QueuedEvent::Error(error));
                        Err(error)
                    }
                }
            }
            SdpEvent::Error { .. } => {
                if let Err(error) = self.links[index].discovery.handle_event(event) {
                    self.drain_sdp(index)?;
                    let error = Error::from(error);
                    self.links[index].state = PanState::Idle;
                    self.links[index].deadline = None;
                    self.emit(QueuedEvent::Error(error));
                    return Err(error);
                }
                Ok(())
            }
        }
    }

    /// Advances time-based state.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.now = now;
        for index in 0..self.links.len() {
            let Some(deadline) = self.links[index].deadline else {
                continue;
            };
            if !Instant::reached(now, deadline) {
                continue;
            }
            let handle = self.links[index].handle;
            let was_connected = self.links[index].connected_emitted;
            let cid = self.links[index].cid;
            self.links[index].deadline = None;
            self.links[index].discovery.reset();
            if let Some(cid) = cid {
                let _ = self.push_action(QueuedAction::L2capDisconnect(cid));
            }
            self.links[index].reset_connection();
            if was_connected {
                self.emit(QueuedEvent::Disconnected {
                    handle,
                    reason: Status::CONNECTION_TIMEOUT,
                });
            }
            self.emit(QueuedEvent::Error(Error::Timeout));
        }
    }

    /// Returns the earliest timer deadline.
    pub fn next_deadline(&self) -> Option<Instant> {
        let mut next: Option<Instant> = None;
        for link in &self.links {
            let Some(deadline) = link.deadline else {
                continue;
            };
            next = Some(match next {
                None => deadline,
                Some(current) if Instant::reached(current, deadline) => deadline,
                Some(current) => current,
            });
        }
        next
    }

    // ---- Polling ------------------------------------------------------

    /// Returns the next action to apply to the core.
    pub fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        self.current_out = None;

        while let Some(action) = self.actions.pop_front() {
            match action {
                QueuedAction::SdpConnect(handle) => {
                    return Some(L2capAction::SdpConnect { handle });
                }
                QueuedAction::SdpSearch(handle) => {
                    let Some(index) = self.link_index(handle) else {
                        continue;
                    };
                    return Some(
                        self.links[index]
                            .discovery
                            .l2cap_action(bt_classic_core::sdp::DiscoveryAction::Search(handle)),
                    );
                }
                QueuedAction::SdpContinue(handle) => {
                    return Some(L2capAction::SdpContinue { handle });
                }
                QueuedAction::SdpDisconnect(handle) => {
                    return Some(L2capAction::SdpDisconnect { handle });
                }
                QueuedAction::L2capConnect {
                    handle,
                    psm,
                    params,
                } => {
                    return Some(L2capAction::Connect {
                        handle,
                        psm,
                        params,
                    });
                }
                QueuedAction::L2capAccept { cid, params } => {
                    return Some(L2capAction::Accept { cid, params });
                }
                QueuedAction::L2capReject { cid, result } => {
                    return Some(L2capAction::Reject { cid, result });
                }
                QueuedAction::L2capDisconnect(cid) => {
                    return Some(L2capAction::Disconnect { cid });
                }
            }
        }

        if self.out.is_empty() {
            for link in &mut self.links {
                if link.disconnect_after_out {
                    link.disconnect_after_out = false;
                    if let Some(cid) = link.cid {
                        return Some(L2capAction::Disconnect { cid });
                    }
                }
            }
            return None;
        }

        let message = self.out.pop_front()?;
        self.current_out = Some(message);
        let message = self.current_out.as_ref()?;
        Some(L2capAction::Send {
            cid: message.cid,
            data: message.as_slice(),
        })
    }

    /// Returns the next application event.
    pub fn poll_event(&mut self) -> Option<PanEvent<'_>> {
        self.current_event = None;
        let event = self.events.pop_front()?;
        self.current_event = Some(event);
        let event = self.current_event.as_ref()?;
        Some(match event {
            QueuedEvent::Connected { handle, peer_role } => PanEvent::Connected {
                handle: *handle,
                peer_role: *peer_role,
            },
            QueuedEvent::Frame {
                handle,
                destination,
                source,
                protocol,
                payload,
            } => PanEvent::Frame {
                handle: *handle,
                frame: EthernetFrame {
                    destination: *destination,
                    source: *source,
                    protocol: *protocol,
                    payload: payload.as_slice(),
                },
            },
            QueuedEvent::FilterChanged { handle } => PanEvent::FilterChanged { handle: *handle },
            QueuedEvent::FilterResponse {
                handle,
                multicast,
                code,
            } => PanEvent::FilterResponse {
                handle: *handle,
                multicast: *multicast,
                code: *code,
            },
            QueuedEvent::SetupFailed { handle, code } => PanEvent::SetupFailed {
                handle: *handle,
                code: *code,
            },
            QueuedEvent::Disconnected { handle, reason } => PanEvent::Disconnected {
                handle: *handle,
                reason: *reason,
            },
            QueuedEvent::SecurityRequired {
                handle,
                requirements,
            } => PanEvent::SecurityRequired {
                handle: *handle,
                requirements: *requirements,
            },
            QueuedEvent::Error(error) => PanEvent::Error(*error),
        })
    }

    // ---- Link handling ------------------------------------------------

    fn link(&self, handle: ConnHandle) -> Option<&Link<FILTERS>> {
        self.links.iter().find(|link| link.handle == handle)
    }

    fn link_index(&self, handle: ConnHandle) -> Option<usize> {
        self.links.iter().position(|link| link.handle == handle)
    }

    fn link_index_or_insert(&mut self, handle: ConnHandle) -> Result<usize, Error> {
        if let Some(index) = self.link_index(handle) {
            return Ok(index);
        }
        let mut link = Link::new(handle, &self.config);
        if let Some(&(_, addr, security)) = self.other_links.iter().find(|link| link.0 == handle) {
            link.addr = Some(addr);
            link.security = security;
        }
        if self.links.push(link).is_err() {
            warn!("pan", "link entry unavailable", text("link table full"));
            return Err(Error::NoResources);
        }
        self.other_links.retain(|link| link.0 != handle);
        Ok(self.links.len() - 1)
    }

    fn connected_index(&self, handle: ConnHandle) -> Result<usize, Error> {
        let index = self.link_index(handle).ok_or(Error::NotFound)?;
        if self.links[index].state != PanState::Connected {
            return Err(Error::UnexpectedState);
        }
        Ok(index)
    }

    fn index_for_cid(&self, cid: ChannelId) -> Option<usize> {
        self.links.iter().position(|link| link.cid == Some(cid))
    }

    fn on_connected(&mut self, handle: ConnHandle, addr: BdAddr) -> Result<(), Error> {
        // Remember the remote address even for an inbound link: a NAP or GN
        // learns the ACL handle before the peer opens BNEP, and compressed
        // headers need the remote BD_ADDR to resolve an omitted source.
        let index = match self.link_index(handle) {
            Some(index) => index,
            None => match self.link_index_or_insert(handle) {
                Ok(index) => index,
                Err(_) => {
                    self.other_links.retain(|link| link.0 != handle);
                    let _ = self.other_links.push((handle, addr, SecurityState::NONE));
                    return Ok(());
                }
            },
        };
        self.links[index].addr = Some(addr);
        if !self.links[index].connect_requested {
            return Ok(());
        }
        if self.links[index].state != PanState::WaitingForSecurity
            && self.links[index].state != PanState::WaitingForLink
        {
            return Ok(());
        }
        if !self.security_satisfied(index) {
            self.require_security(index);
            return Ok(());
        }
        self.begin_discovery(index)
    }

    fn on_disconnected(&mut self, handle: ConnHandle, reason: Status) -> Result<(), Error> {
        self.other_links.retain(|link| link.0 != handle);
        let Some(index) = self.link_index(handle) else {
            return Ok(());
        };
        let was_connected = self.links[index].connected_emitted;
        // The controller may give this handle to another device next, or a new
        // handle to this one.
        let _ = self.links.swap_remove(index);
        if was_connected {
            self.emit(QueuedEvent::Disconnected { handle, reason });
        }
        Ok(())
    }

    fn on_security(&mut self, handle: ConnHandle, state: SecurityState) -> Result<(), Error> {
        let Some(index) = self.link_index(handle) else {
            if let Some(link) = self.other_links.iter_mut().find(|link| link.0 == handle) {
                link.2 = state;
            }
            return Ok(());
        };
        self.links[index].security = state;
        if self.links[index].awaiting_security && self.security_satisfied(index) {
            self.links[index].awaiting_security = false;
            if self.links[index].connect_requested
                && matches!(
                    self.links[index].state,
                    PanState::WaitingForSecurity | PanState::WaitingForLink
                )
            {
                self.begin_discovery(index)?;
            }
        }
        Ok(())
    }

    fn on_channel_request(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
    ) -> Result<(), Error> {
        if psm != bnep::PSM {
            return Ok(());
        }
        if !self.listening {
            return self.push_action(QueuedAction::L2capReject {
                cid,
                result: ConnectionResult::NoResourcesAvailable,
            });
        }
        let index = match self.link_index_or_insert(handle) {
            Ok(index) => index,
            Err(_) => {
                return self.push_action(QueuedAction::L2capReject {
                    cid,
                    result: ConnectionResult::NoResourcesAvailable,
                });
            }
        };
        if self.links[index].cid.is_some() {
            return self.push_action(QueuedAction::L2capReject {
                cid,
                result: ConnectionResult::NoResourcesAvailable,
            });
        }
        self.links[index].connect_requested = true;
        self.links[index].state = PanState::Connecting;
        self.links[index].set_deadline(self.now, self.config.connect_timeout);
        self.push_action(QueuedAction::L2capAccept {
            cid,
            params: self.config.params,
        })
    }

    fn on_channel_opened(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        mtu: u16,
        direction: ChannelDirection,
    ) -> Result<(), Error> {
        if psm == SDP_PSM {
            if direction != ChannelDirection::Outbound {
                return Ok(());
            }
            let Some(index) = self.link_index(handle) else {
                return Ok(());
            };
            self.links[index]
                .discovery
                .on_channel_opened(handle, cid, psm, direction);
            return self.drain_sdp(index);
        }

        if psm != bnep::PSM {
            return Ok(());
        }
        let Some(index) = self.link_index(handle) else {
            return Ok(());
        };
        self.links[index].cid = Some(cid);
        self.links[index].mtu = mtu;
        if direction == ChannelDirection::Outbound {
            let peer_role = self.links[index]
                .info
                .map(|info| info.role)
                .unwrap_or(self.config.peer_role);
            self.links[index].peer_role = Some(peer_role);
            self.links[index].state = PanState::SettingUp;
            self.links[index].awaiting_setup_response = true;
            self.links[index].set_deadline(self.now, self.config.connect_timeout);
            self.queue_setup_request(index, peer_role)?;
        } else {
            self.links[index].state = PanState::SettingUp;
            self.links[index].set_deadline(self.now, self.config.connect_timeout);
        }
        Ok(())
    }

    fn on_channel_closed(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        direction: ChannelDirection,
        reason: Status,
    ) -> Result<(), Error> {
        for index in 0..self.links.len() {
            if self.links[index].handle != handle {
                continue;
            }
            if self.links[index]
                .discovery
                .on_channel_closed(handle, cid, psm, direction)
                .is_err()
            {
                self.links[index].state = PanState::Idle;
                self.links[index].deadline = None;
                self.emit(QueuedEvent::Error(Error::NotFound));
            }
        }

        let Some(index) = self.index_for_cid(cid) else {
            return Ok(());
        };
        let handle = self.links[index].handle;
        let was_connected = self.links[index].connected_emitted;
        self.links[index].reset_connection();
        self.links[index].discovery.reset();
        if was_connected {
            self.emit(QueuedEvent::Disconnected { handle, reason });
        }
        Ok(())
    }

    fn begin_discovery(&mut self, index: usize) -> Result<(), Error> {
        let handle = self.links[index].handle;
        self.links[index]
            .discovery
            .start_with(handle, self.config.peer_role.uuid())
            .map_err(Error::from)?;
        self.links[index].state = PanState::Discovering;
        self.links[index].set_deadline(self.now, self.config.connect_timeout);
        self.drain_sdp(index)
    }

    fn begin_connect(&mut self, index: usize) -> Result<(), Error> {
        let handle = self.links[index].handle;
        let Some(info) = self.links[index].info else {
            return Err(Error::NotFound);
        };
        self.links[index].state = PanState::Connecting;
        self.links[index].set_deadline(self.now, self.config.connect_timeout);
        self.push_action(QueuedAction::L2capConnect {
            handle,
            psm: info.psm,
            params: self.config.params,
        })
    }

    fn drain_sdp(&mut self, index: usize) -> Result<(), Error> {
        while let Some(action) = self.links[index].discovery.pop_action() {
            let queued = match action {
                L2capAction::SdpConnect { handle } => QueuedAction::SdpConnect(handle),
                L2capAction::SdpSearch { handle, .. } => QueuedAction::SdpSearch(handle),
                L2capAction::SdpContinue { handle } => QueuedAction::SdpContinue(handle),
                L2capAction::SdpDisconnect { handle } => QueuedAction::SdpDisconnect(handle),
                _ => continue,
            };
            self.push_action(queued)?;
        }
        Ok(())
    }

    // ---- BNEP ---------------------------------------------------------

    fn on_data(&mut self, cid: ChannelId, packet: &[u8]) -> Result<(), Error> {
        let Some(index) = self.index_for_cid(cid) else {
            return Ok(());
        };
        match bnep::parse(packet) {
            Ok(Packet::Control(control)) => self.on_control(index, control),
            Ok(Packet::Ethernet(frame)) => self.on_frame(
                index,
                frame.destination,
                frame.source,
                frame.protocol,
                frame.payload,
            ),
            Ok(Packet::Compressed {
                destination,
                source,
                protocol,
                payload,
            }) => {
                // A compressed header omits the address of the link endpoint:
                // the local BD_ADDR for the destination and the remote
                // BD_ADDR for the source. Both are carried as displayed
                // (big-endian) Ethernet MAC addresses.
                let Some(destination) = destination.or_else(|| self.local_mac()) else {
                    return self.protocol_error(index, Error::Malformed);
                };
                let Some(source) = source.or_else(|| self.links[index].addr.map(mac_from_bd_addr))
                else {
                    return self.protocol_error(index, Error::Malformed);
                };
                self.on_frame(index, destination, source, protocol, payload)
            }
            Ok(Packet::Other { .. }) => Ok(()),
            Err(_) => self.protocol_error(index, Error::Malformed),
        }
    }

    fn on_frame(
        &mut self,
        index: usize,
        destination: MacAddr,
        source: MacAddr,
        protocol: u16,
        payload: &[u8],
    ) -> Result<(), Error> {
        if self.links[index].state != PanState::Connected {
            return Ok(());
        }
        let mut copy = Vec::new();
        if copy.extend_from_slice(payload).is_err() {
            self.emit(QueuedEvent::Error(Error::NoResources));
            return Ok(());
        }
        let handle = self.links[index].handle;
        self.emit(QueuedEvent::Frame {
            handle,
            destination,
            source,
            protocol,
            payload: copy,
        });
        Ok(())
    }

    fn on_control(&mut self, index: usize, control: ControlMessage<'_>) -> Result<(), Error> {
        match control {
            ControlMessage::SetupConnectionRequest {
                uuid_size,
                destination,
                source,
            } => self.on_setup_request(index, uuid_size, destination, source),
            ControlMessage::SetupConnectionResponse(code) => self.on_setup_response(index, code),
            ControlMessage::FilterNetTypeSet(data) => self.on_filter_net_type_set(index, data),
            ControlMessage::FilterMulticastSet(data) => self.on_filter_multicast_set(index, data),
            ControlMessage::FilterNetTypeResponse(code) => {
                let handle = self.links[index].handle;
                self.emit(QueuedEvent::FilterResponse {
                    handle,
                    multicast: false,
                    code,
                });
                Ok(())
            }
            ControlMessage::FilterMulticastResponse(code) => {
                let handle = self.links[index].handle;
                self.emit(QueuedEvent::FilterResponse {
                    handle,
                    multicast: true,
                    code,
                });
                Ok(())
            }
            ControlMessage::CommandNotUnderstood(_) => Ok(()),
            ControlMessage::Other(control) => self.queue_command_not_understood(index, control),
        }
    }

    fn on_setup_request(
        &mut self,
        index: usize,
        uuid_size: u8,
        destination: Option<bt_core::Uuid>,
        source: Option<bt_core::Uuid>,
    ) -> Result<(), Error> {
        if !matches!(uuid_size, 2 | 4 | 16) {
            return self.setup_failure(index, SetupResponse::InvalidUuidSize);
        }
        let Some(destination) = destination.and_then(PanRole::from_uuid) else {
            return self.setup_failure(index, SetupResponse::InvalidDestinationService);
        };
        if destination != self.config.role {
            return self.setup_failure(index, SetupResponse::InvalidDestinationService);
        }
        let Some(source) = source.and_then(PanRole::from_uuid) else {
            return self.setup_failure(index, SetupResponse::InvalidSourceService);
        };
        if !bnep::role_pair_allowed(destination, source) {
            return self.setup_failure(index, SetupResponse::InvalidSourceService);
        }
        if self.links[index].connected_emitted {
            return self.queue_setup_response(index, SetupResponse::Success);
        }
        self.links[index].peer_role = Some(source);
        self.links[index].state = PanState::Connected;
        self.links[index].connected_emitted = true;
        self.links[index].deadline = None;
        self.queue_setup_response(index, SetupResponse::Success)?;
        let handle = self.links[index].handle;
        self.emit(QueuedEvent::Connected {
            handle,
            peer_role: source,
        });
        Ok(())
    }

    fn on_setup_response(&mut self, index: usize, code: SetupResponse) -> Result<(), Error> {
        if !self.links[index].awaiting_setup_response {
            return Ok(());
        }
        self.links[index].awaiting_setup_response = false;
        self.links[index].deadline = None;
        if code == SetupResponse::Success {
            let peer_role = self.links[index].peer_role.unwrap_or(self.config.peer_role);
            self.links[index].peer_role = Some(peer_role);
            self.links[index].state = PanState::Connected;
            self.links[index].connected_emitted = true;
            let handle = self.links[index].handle;
            self.emit(QueuedEvent::Connected { handle, peer_role });
            return Ok(());
        }
        let handle = self.links[index].handle;
        self.emit(QueuedEvent::SetupFailed { handle, code });
        self.links[index].state = PanState::Disconnecting;
        self.links[index].disconnect_after_out = self.links[index].cid.is_some();
        Ok(())
    }

    fn on_filter_net_type_set(&mut self, index: usize, data: &[u8]) -> Result<(), Error> {
        if !data.len().is_multiple_of(bnep::NET_TYPE_RANGE_LEN) {
            return self.queue_filter_net_type_response(index, FilterResponse::InvalidRange);
        }
        let mut ranges = Vec::new();
        for range in bnep::net_type_ranges(data) {
            if range.start > range.end {
                return self.queue_filter_net_type_response(index, FilterResponse::InvalidRange);
            }
            if ranges.push(range).is_err() {
                return self.queue_filter_net_type_response(index, FilterResponse::LimitReached);
            }
        }
        self.links[index].peer_net_type_filters = ranges;
        self.queue_filter_net_type_response(index, FilterResponse::Success)?;
        let handle = self.links[index].handle;
        self.emit(QueuedEvent::FilterChanged { handle });
        Ok(())
    }

    fn on_filter_multicast_set(&mut self, index: usize, data: &[u8]) -> Result<(), Error> {
        if !data.len().is_multiple_of(bnep::MULTICAST_RANGE_LEN) {
            return self.queue_filter_multicast_response(index, FilterResponse::InvalidRange);
        }
        let mut ranges = Vec::new();
        for range in bnep::multicast_ranges(data) {
            if range.start > range.end {
                return self.queue_filter_multicast_response(index, FilterResponse::InvalidRange);
            }
            if ranges.push(range).is_err() {
                return self.queue_filter_multicast_response(index, FilterResponse::LimitReached);
            }
        }
        self.links[index].peer_multicast_filters = ranges;
        self.queue_filter_multicast_response(index, FilterResponse::Success)?;
        let handle = self.links[index].handle;
        self.emit(QueuedEvent::FilterChanged { handle });
        Ok(())
    }

    fn setup_failure(&mut self, index: usize, code: SetupResponse) -> Result<(), Error> {
        let handle = self.links[index].handle;
        if let Err(error) = self.queue_setup_response(index, code) {
            self.emit(QueuedEvent::Error(error));
        }
        self.emit(QueuedEvent::SetupFailed { handle, code });
        self.links[index].state = PanState::Disconnecting;
        self.links[index].deadline = None;
        self.links[index].disconnect_after_out = self.links[index].cid.is_some();
        Ok(())
    }

    fn queue_setup_request(&mut self, index: usize, peer_role: PanRole) -> Result<(), Error> {
        let cid = self.links[index].cid.ok_or(Error::UnexpectedState)?;
        let mut buffer = [0u8; 8];
        let len = bnep::encode_setup_connection_request(peer_role, self.config.role, &mut buffer)?;
        self.queue_out(cid, &buffer[..len])
    }

    fn queue_setup_response(&mut self, index: usize, code: SetupResponse) -> Result<(), Error> {
        let cid = self.links[index].cid.ok_or(Error::UnexpectedState)?;
        let mut buffer = [0u8; 4];
        let len = bnep::encode_setup_connection_response(code, &mut buffer)?;
        self.queue_out(cid, &buffer[..len])
    }

    fn queue_command_not_understood(&mut self, index: usize, control: u8) -> Result<(), Error> {
        let cid = self.links[index].cid.ok_or(Error::UnexpectedState)?;
        let mut buffer = [0u8; 3];
        let len = bnep::encode_command_not_understood(control, &mut buffer)?;
        self.queue_out(cid, &buffer[..len])
    }

    fn queue_filter_net_type_response(
        &mut self,
        index: usize,
        response: FilterResponse,
    ) -> Result<(), Error> {
        let cid = self.links[index].cid.ok_or(Error::UnexpectedState)?;
        let mut buffer = [0u8; 4];
        let len = bnep::encode_filter_net_type_response(response, &mut buffer)?;
        self.queue_out(cid, &buffer[..len])
    }

    fn queue_filter_multicast_response(
        &mut self,
        index: usize,
        response: FilterResponse,
    ) -> Result<(), Error> {
        let cid = self.links[index].cid.ok_or(Error::UnexpectedState)?;
        let mut buffer = [0u8; 4];
        let len = bnep::encode_filter_multicast_response(response, &mut buffer)?;
        self.queue_out(cid, &buffer[..len])
    }

    fn queue_out(&mut self, cid: ChannelId, data: &[u8]) -> Result<(), Error> {
        if self.out.is_full() {
            return Err(Error::WouldBlock);
        }
        let message = OutMessage::new(cid, data)?;
        self.out.push_back(message).map_err(|_| Error::WouldBlock)
    }

    fn protocol_error(&mut self, _index: usize, error: Error) -> Result<(), Error> {
        self.protocol_errors = self.protocol_errors.saturating_add(1);
        self.emit(QueuedEvent::Error(error));
        Ok(())
    }

    fn local_mac(&self) -> Option<MacAddr> {
        (self.local_addr != BdAddr::NULL).then(|| mac_from_bd_addr(self.local_addr))
    }

    // ---- Helpers ------------------------------------------------------

    fn security_satisfied(&self, index: usize) -> bool {
        match self.config.security {
            Some(requirements) => requirements.is_satisfied_by(self.links[index].security),
            None => true,
        }
    }

    fn require_security(&mut self, index: usize) {
        let handle = self.links[index].handle;
        self.links[index].state = PanState::WaitingForSecurity;
        if self.links[index].awaiting_security {
            return;
        }
        self.links[index].awaiting_security = true;
        if let Some(requirements) = self.config.security {
            self.emit(QueuedEvent::SecurityRequired {
                handle,
                requirements,
            });
        }
    }

    fn push_action(&mut self, action: QueuedAction) -> Result<(), Error> {
        self.actions
            .push_back(action)
            .map_err(|_| Error::NoResources)
    }

    fn emit(&mut self, event: QueuedEvent<BUFFER>) {
        if self.events.push_back(event).is_err() {
            self.events_dropped = self.events_dropped.saturating_add(1);
        }
    }
}

/// Returns the Ethernet MAC address corresponding to a BD_ADDR.
///
/// BNEP uses the conventional, displayed (`AA:BB:CC:DD:EE:FF`) BD_ADDR order
/// as the Ethernet address; [`BdAddr`] stores the HCI wire order, so the
/// octets are reversed here.
fn mac_from_bd_addr(addr: BdAddr) -> MacAddr {
    let octets = addr.octets();
    MacAddr::new([
        octets[5], octets[4], octets[3], octets[2], octets[1], octets[0],
    ])
}

/// A PAN facade with the default capacities.
pub type DefaultPan = Pan<4, 1691, 8, 8, 4, 8>;

impl<
    const LINKS: usize,
    const BUFFER: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
    const FILTERS: usize,
> CoreEventHandler for Pan<LINKS, BUFFER, ACTIONS, EVENTS, OUT, FILTERS>
{
    type Error = Error;

    fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Self::Error> {
        Pan::handle_core_event(self, now, event)
    }
}

impl<
    const LINKS: usize,
    const BUFFER: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
    const FILTERS: usize,
> Registrar for Pan<LINKS, BUFFER, ACTIONS, EVENTS, OUT, FILTERS>
{
    fn register<S: HostOps>(&self, stack: &mut S, owner: OwnerId) -> Result<(), Error> {
        self.register_psms(stack, owner).map_err(Error::Core)
    }
}

impl<
    const LINKS: usize,
    const BUFFER: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
    const FILTERS: usize,
> Timeline for Pan<LINKS, BUFFER, ACTIONS, EVENTS, OUT, FILTERS>
{
    fn handle_timeout(&mut self, now: Instant) {
        Pan::handle_timeout(self, now);
    }

    fn next_deadline(&self) -> Option<Instant> {
        Pan::next_deadline(self)
    }
}

impl<
    const LINKS: usize,
    const BUFFER: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
    const FILTERS: usize,
> Listening for Pan<LINKS, BUFFER, ACTIONS, EVENTS, OUT, FILTERS>
{
    fn listen(&mut self, now: Instant) -> Result<(), Error> {
        Pan::listen(self, now)
    }

    fn is_listening(&self) -> bool {
        Pan::is_listening(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bt_classic_core::{EncryptionEnabled, SecurityRequirements};
    use bt_core::Role;

    const CLIENT_ADDR: BdAddr = BdAddr::new([1, 2, 3, 4, 5, 6]);

    fn link_up(pan: &mut Pan<1>, handle: ConnHandle, addr: BdAddr) {
        let event = Event::Connected {
            handle,
            addr,
            role: Role::Peripheral,
            encryption: EncryptionEnabled::Off,
        };
        pan.handle_core_event(Instant::ZERO, &event).unwrap();
    }

    fn link_down(pan: &mut Pan<1>, handle: ConnHandle) {
        let event = Event::Disconnected {
            handle,
            addr: BdAddr::NULL,
            reason: Status::REMOTE_USER_TERMINATED_CONNECTION,
        };
        pan.handle_core_event(Instant::ZERO, &event).unwrap();
    }

    /// A phone without PAN takes the only entry before the client connects.
    #[test]
    fn a_link_that_waited_for_an_entry_keeps_its_address_and_security() {
        let phone = ConnHandle::new(1).unwrap();
        let client = ConnHandle::new(2).unwrap();
        for client_returns in [false, true] {
            let mut pan: Pan<1> = Pan::new(PanConfig {
                security: Some(SecurityRequirements::encrypted()),
                ..PanConfig::default()
            })
            .unwrap();
            link_up(&mut pan, phone, BdAddr::NULL);
            link_up(&mut pan, client, CLIENT_ADDR);
            let secured = Event::AuthenticationComplete {
                handle: Some(client),
                addr: CLIENT_ADDR,
                status: Status::SUCCESS,
                security: SecurityState {
                    authenticated: true,
                    encryption: EncryptionEnabled::OnAesCcm,
                    key_size: 16,
                    ..SecurityState::NONE
                },
            };
            pan.handle_core_event(Instant::ZERO, &secured).unwrap();
            if client_returns {
                link_down(&mut pan, client);
            }
            link_down(&mut pan, phone);
            if client_returns {
                link_up(&mut pan, client, CLIENT_ADDR);
            }

            pan.connect(Instant::ZERO, client).unwrap();
            // The new link of a client that returns is not secure yet.
            assert_eq!(pan.poll_action().is_none(), client_returns);
            // Compressed packets leave out the address of the client.
            assert_eq!(pan.links[0].addr, Some(CLIENT_ADDR));
        }
    }
}
