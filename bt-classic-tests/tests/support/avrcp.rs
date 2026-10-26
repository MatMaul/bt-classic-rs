//! Shared harness for the live AVRCP interoperability tests.
//!
//! Each test spawns a peer that acts as an AVRCP Target or Controller, drives
//! one of our [`AvrcpController`] or [`AvrcpTarget`] facades over a real HCI
//! link, and exercises SDP discovery, the AVCTP control channel, unit and
//! subunit information, capabilities, metadata, play status, passthrough,
//! absolute volume, notifications, and teardown.
//!
//! The peer-independent bodies live here so the Bumble and BTstack suites
//! assert the same Rust-side behavior. Browsing is not exercised live: both
//! peers either do not implement it (Bumble) or require the optional ERTM
//! configuration for the browsing channel (BTstack). The two-stack tests keep
//! browsing coverage in `tests/stack_avrcp.rs`.
#![allow(dead_code)]

use std::collections::VecDeque;
use std::os::unix::net::UnixStream;
use std::thread;
use std::time::{Duration as StdDuration, Instant as StdInstant};

use bt_classic_avrcp::pdu::{
    CapabilityId, MEDIA_ATTRIBUTE_ARTIST, MEDIA_ATTRIBUTE_TITLE, PDU_GET_TOTAL_NUMBER_OF_ITEMS,
    PDU_SET_BROWSED_PLAYER, SCOPE_MEDIA_PLAYER,
};
use bt_classic_avrcp::{
    AvrcpAction, AvrcpConfig, AvrcpController, AvrcpEvent, AvrcpInput, AvrcpState, AvrcpStatus,
    AvrcpTarget, MetadataConfig, NotificationEvent, PassthroughOperation, PlayStatus, TargetConfig,
    avrcp_target_record,
};
use bt_classic_core::{
    BdAddr, ChannelId, ConnHandle, DEFAULT_MTU, DefaultStack, ErtmParams, Event as CoreEvent,
    Instant, L2capChannelParams, L2capModeMask, PsmPolicy, SdpConfig, ServiceRecord, StackConfig,
};

use super::interop::{
    Clock, HciLink, PEER_ADDR, Peer, PeerOptions, PeerOutcome, PeerRole, PeerScenario,
};

/// The AVCTP control PSM.
pub const CONTROL_PSM: u16 = 0x0017;
/// The AVCTP browsing PSM.
pub const BROWSING_PSM: u16 = 0x001b;

/// The target feature mask our AVRCP target advertises.
pub const TARGET_FEATURES: u16 = 0x0071;

static TARGET_RECORDS: [ServiceRecord; 1] =
    *avrcp_target_record!(TARGET_FEATURES, bt_classic_avrcp::sdp::AVRCP_VERSION_1_5);
static TARGET_DATABASE: &[ServiceRecord] = &TARGET_RECORDS;

const CONNECT_TIMEOUT: StdDuration = StdDuration::from_secs(25);
const EVENT_TIMEOUT: StdDuration = StdDuration::from_secs(25);
const FINISH_TIMEOUT: StdDuration = StdDuration::from_secs(40);
const PEER_DURATION: StdDuration = StdDuration::from_secs(60);

/// What a peer implements beyond the mandatory control-plane exchange.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AvrcpCapabilities {
    /// The peer answers AV/C unit and subunit information requests.
    pub unit_info: bool,
    /// The peer answers the company-identifier capability query.
    pub company_ids: bool,
    /// The peer exchanges now-playing metadata.
    pub metadata: bool,
    /// The peer implements the optional AVRCP browsing channel.
    pub browsing: bool,
}

impl AvrcpCapabilities {
    /// The full control plane and browsing channel.
    pub const FULL: Self = Self {
        unit_info: true,
        company_ids: true,
        metadata: true,
        browsing: true,
    };
}

/// Which side of AVRCP our stack drives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AvrcpSessionRole {
    /// Our [`AvrcpController`] drives a peer target.
    Controller,
    /// Our [`AvrcpTarget`] serves a peer controller.
    Target,
}

/// An owned snapshot of an [`AvrcpEvent`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Seen {
    Connected,
    BrowsingConnected,
    BrowsingDisconnected,
    Passthrough {
        operation: PassthroughOperation,
        pressed: bool,
    },
    Notification(NotificationEvent),
    Volume(u8),
    Metadata(Vec<u8>),
    PlayStatus(PlayStatus),
    Capabilities {
        capability: u8,
        data: Vec<u8>,
    },
    UnitInfo {
        unit_type: u8,
        company_id: u32,
    },
    SubunitInfo {
        page: u8,
    },
    BrowsingResponse {
        pdu: u8,
        status: AvrcpStatus,
        uid_counter: u16,
        item_count: u32,
    },
    Disconnected,
    Error(bt_classic_avrcp::Error),
}

fn seen(event: AvrcpEvent<'_>) -> Seen {
    match event {
        AvrcpEvent::Connected { .. } => Seen::Connected,
        AvrcpEvent::BrowsingConnected { .. } => Seen::BrowsingConnected,
        AvrcpEvent::BrowsingDisconnected { .. } => Seen::BrowsingDisconnected,
        AvrcpEvent::Passthrough {
            operation, pressed, ..
        } => Seen::Passthrough { operation, pressed },
        AvrcpEvent::Notification { event, .. } => Seen::Notification(event),
        AvrcpEvent::Volume { absolute, .. } => Seen::Volume(absolute),
        AvrcpEvent::Metadata { attributes, .. } => Seen::Metadata(attributes.to_vec()),
        AvrcpEvent::PlayStatus { status, .. } => Seen::PlayStatus(status),
        AvrcpEvent::Capabilities {
            capability,
            data,
            len,
            ..
        } => Seen::Capabilities {
            capability,
            data: data[..usize::from(len)].to_vec(),
        },
        AvrcpEvent::UnitInfo {
            unit_type,
            company_id,
            ..
        } => Seen::UnitInfo {
            unit_type,
            company_id,
        },
        AvrcpEvent::SubunitInfo { page, .. } => Seen::SubunitInfo { page },
        AvrcpEvent::BrowsingResponse {
            pdu,
            status,
            uid_counter,
            item_count,
            ..
        } => Seen::BrowsingResponse {
            pdu,
            status,
            uid_counter,
            item_count,
        },
        AvrcpEvent::Disconnected { .. } => Seen::Disconnected,
        AvrcpEvent::SecurityRequired { .. } => {
            Seen::Error(bt_classic_avrcp::Error::InsufficientSecurity)
        }
        AvrcpEvent::Error(error) => Seen::Error(error),
    }
}

enum Device {
    Controller(AvrcpController),
    Target(AvrcpTarget),
}

impl Device {
    fn handle_core_event(
        &mut self,
        now: Instant,
        input: AvrcpInput<'_>,
    ) -> Result<(), bt_classic_avrcp::Error> {
        match self {
            Self::Controller(controller) => controller.handle_core_event(now, input),
            Self::Target(target) => target.handle_core_event(now, input),
        }
    }

    fn poll_action(&mut self) -> Option<AvrcpAction<'_>> {
        match self {
            Self::Controller(controller) => controller.poll_action(),
            Self::Target(target) => target.poll_action(),
        }
    }

    fn poll_event(&mut self) -> Option<AvrcpEvent<'_>> {
        match self {
            Self::Controller(controller) => controller.poll_event(),
            Self::Target(target) => target.poll_event(),
        }
    }

    fn handle_timeout(&mut self, now: Instant) {
        match self {
            Self::Controller(controller) => controller.handle_timeout(now),
            Self::Target(target) => target.handle_timeout(now),
        }
    }

    fn state(&self) -> AvrcpState {
        match self {
            Self::Controller(controller) => controller.state(),
            Self::Target(target) => target.state(),
        }
    }

    fn is_connected(&self) -> bool {
        match self {
            Self::Controller(controller) => controller.is_connected(),
            Self::Target(target) => target.is_connected(),
        }
    }

    fn is_browsing(&self) -> bool {
        match self {
            Self::Controller(controller) => controller.is_browsing(),
            Self::Target(target) => target.is_browsing(),
        }
    }

    fn protocol_errors(&self) -> u32 {
        match self {
            Self::Controller(controller) => controller.protocol_errors(),
            Self::Target(target) => target.protocol_errors(),
        }
    }

    fn connect(&mut self, now: Instant, addr: BdAddr) -> Result<(), bt_classic_avrcp::Error> {
        match self {
            Self::Controller(controller) => controller.connect(now, addr),
            Self::Target(_) => Err(bt_classic_avrcp::Error::UnexpectedState),
        }
    }

    fn listen(&mut self, now: Instant) -> Result<(), bt_classic_avrcp::Error> {
        match self {
            Self::Target(target) => target.listen(now),
            Self::Controller(_) => Err(bt_classic_avrcp::Error::UnexpectedState),
        }
    }

    fn disconnect(&mut self, now: Instant) -> Result<(), bt_classic_avrcp::Error> {
        match self {
            Self::Controller(controller) => controller.disconnect(now),
            Self::Target(target) => target.disconnect(now),
        }
    }

    fn controller(&mut self) -> Result<&mut AvrcpController, String> {
        match self {
            Self::Controller(controller) => Ok(controller),
            Self::Target(_) => Err("the session is not an AVRCP controller".into()),
        }
    }

    fn target(&mut self) -> Result<&mut AvrcpTarget, String> {
        match self {
            Self::Target(target) => Ok(target),
            Self::Controller(_) => Err("the session is not an AVRCP target".into()),
        }
    }
}

/// A spawned AVRCP peer together with our facade and HCI link.
pub struct AvrcpHarness {
    peer: Peer,
    link: HciLink,
    clock: Clock,
    device: Device,
    role: AvrcpSessionRole,
    events: Vec<Seen>,
    pending_l2cap: VecDeque<(ChannelId, Vec<u8>)>,
    pending_connects: VecDeque<(ConnHandle, u16, L2capChannelParams)>,
    pending_disconnects: Vec<ChannelId>,
    last_command: &'static str,
}

impl AvrcpHarness {
    /// Spawns a peer, brings up the HCI link, and starts the AVRCP session.
    pub fn start(role: AvrcpSessionRole, browsing: bool) -> Result<Self, String> {
        let peer_role = match role {
            AvrcpSessionRole::Controller => PeerRole::AvrcpTarget,
            AvrcpSessionRole::Target => PeerRole::AvrcpController,
        };

        let clock = Clock::new();
        let options = PeerOptions {
            role: peer_role,
            scenario: PeerScenario::AvrcpSession,
            packets: 0,
            duration: PEER_DURATION,
            wideband: false,
        };
        // BTstack's browsing L2CAP service requires an authenticated and
        // encrypted link. Secure browsing-enabled sessions before AVRCP starts.
        let mut peer = if browsing {
            Peer::spawn_encrypted(options)
        } else {
            Peer::spawn(options)
        }
        .map_err(|error| format!("spawn peer: {error}"))?;
        peer.wait_ready(StdDuration::from_secs(20))?;

        let stream = UnixStream::connect(peer.socket_path())
            .map_err(|error| format!("connect to peer HCI socket: {error}"))?;
        let mut link = HciLink::new(stream, DefaultStack::new(stack_config(role)))
            .map_err(|error| format!("wrap HCI socket: {error}"))?;
        link.stack.init(clock.now());
        wait_initialized(&mut link, &clock)?;
        link.stack
            .register_psm(CONTROL_PSM, PsmPolicy::manual(DEFAULT_MTU))
            .map_err(|error| format!("register the AVCTP control PSM: {error:?}"))?;
        if browsing && role == AvrcpSessionRole::Target {
            let policy = PsmPolicy::manual(DEFAULT_MTU)
                .with_accept_modes(
                    L2capModeMask::BASIC.union(L2capModeMask::ENHANCED_RETRANSMISSION),
                )
                .with_ertm(ErtmParams::new());
            link.stack
                .register_psm(BROWSING_PSM, policy)
                .map_err(|error| format!("register the AVCTP browsing PSM: {error:?}"))?;
        }

        let device = match role {
            AvrcpSessionRole::Controller => Device::Controller(
                AvrcpController::new(AvrcpConfig {
                    browsing,
                    browsing_params: browsing_params(browsing),
                    ..AvrcpConfig::default()
                })
                .map_err(|error| format!("create the AVRCP controller: {error:?}"))?,
            ),
            AvrcpSessionRole::Target => Device::Target(
                AvrcpTarget::new(AvrcpConfig {
                    browsing,
                    browsing_params: browsing_params(browsing),
                    target: target_config(),
                    ..AvrcpConfig::default()
                })
                .map_err(|error| format!("create the AVRCP target: {error:?}"))?,
            ),
        };

        let mut harness = Self {
            peer,
            link,
            clock,
            device,
            role,
            events: Vec::new(),
            pending_l2cap: VecDeque::new(),
            pending_connects: VecDeque::new(),
            pending_disconnects: Vec::new(),
            last_command: "connect",
        };

        harness
            .peer
            .signal_rust_ready()
            .map_err(|error| format!("signal rust ready: {error}"))?;

        let now = harness.clock.now();
        if role == AvrcpSessionRole::Target {
            harness
                .device
                .listen(now)
                .map_err(|error| format!("cannot start AVRCP listening: {error:?}"))?;
        }
        harness
            .link
            .stack
            .connect(now, PEER_ADDR)
            .map_err(|error| format!("cannot page the peer: {error:?}"))?;
        harness.wait_for_acl_link()?;

        if browsing {
            harness.secure_link()?;
        }

        if role == AvrcpSessionRole::Controller {
            let now = harness.clock.now();
            harness
                .device
                .connect(now, PEER_ADDR)
                .map_err(|error| format!("cannot start AVRCP discovery: {error:?}"))?;
        }

        Ok(harness)
    }

    fn secure_link(&mut self) -> Result<(), String> {
        let handle = self
            .link
            .stack
            .connections()
            .next()
            .map(|connection| connection.handle)
            .ok_or_else(|| "the ACL link disappeared before security setup".to_string())?;

        self.link.answer_security(true);
        let now = self.clock.now();
        self.link
            .stack
            .authenticate(now, handle)
            .map_err(|error| format!("cannot authenticate the link: {error:?}"))?;
        self.wait_for_security(handle, true)?;

        let now = self.clock.now();
        self.link
            .stack
            .encrypt(now, handle, true)
            .map_err(|error| format!("cannot enable encryption: {error:?}"))?;
        self.wait_for_security(handle, false)?;
        Ok(())
    }

    fn wait_for_security(&mut self, handle: ConnHandle, authenticated: bool) -> Result<(), String> {
        let deadline = StdInstant::now() + StdDuration::from_secs(20);
        loop {
            self.pump()?;
            let state = self.link.stack.security(handle);
            let ready = state.is_some_and(|state| {
                if authenticated {
                    state.authenticated
                } else {
                    state.encrypted
                }
            });
            if ready {
                return Ok(());
            }
            if self.link.is_closed() {
                return Err(format!(
                    "the peer closed the transport during security setup; peer log:\n{}",
                    self.peer.log_tail()
                ));
            }
            if StdInstant::now() >= deadline {
                return Err(format!(
                    "the link did not reach the requested security state; peer log:\n{}",
                    self.peer.log_tail()
                ));
            }
            thread::sleep(StdDuration::from_millis(1));
        }
    }

    fn wait_for_acl_link(&mut self) -> Result<(), String> {
        let deadline = StdInstant::now() + CONNECT_TIMEOUT;
        loop {
            self.pump()?;
            if self.link.stack.connections().next().is_some() {
                return Ok(());
            }
            if self.link.is_closed() {
                return Err(format!(
                    "the peer closed the transport before the ACL link; peer log:\n{}",
                    self.peer.log_tail()
                ));
            }
            if StdInstant::now() >= deadline {
                return Err(format!(
                    "the ACL link did not come up; peer log:\n{}",
                    self.peer.log_tail()
                ));
            }
            thread::sleep(StdDuration::from_millis(1));
        }
    }

    /// The current time used by the profile.
    pub fn now(&self) -> Instant {
        self.clock.now()
    }

    /// Returns every application event observed so far.
    pub fn events(&self) -> &[Seen] {
        &self.events
    }

    /// Returns the current profile state.
    pub fn state(&self) -> AvrcpState {
        self.device.state()
    }

    /// Returns whether the control channel is open.
    pub fn is_connected(&self) -> bool {
        self.device.is_connected()
    }

    /// Returns whether the browsing channel is open.
    pub fn is_browsing(&self) -> bool {
        self.device.is_browsing()
    }

    /// Returns the target's advertised AVRCP version, once discovered.
    pub fn peer_version(&self) -> Option<u16> {
        match &self.device {
            Device::Controller(controller) => Some(controller.peer_version()),
            Device::Target(_) => None,
        }
    }

    /// Returns the target's advertised feature mask, once discovered.
    pub fn peer_features(&self) -> Option<u32> {
        match &self.device {
            Device::Controller(controller) => Some(controller.peer_features()),
            Device::Target(_) => None,
        }
    }

    /// Waits for the AVCTP control channel.
    pub fn wait_for_connected(&mut self) -> Result<(), String> {
        self.wait_for_event(CONNECT_TIMEOUT, |event| matches!(event, Seen::Connected))?;
        if !self.device.is_connected() {
            return Err("the profile did not report an open control channel".into());
        }
        Ok(())
    }

    /// Waits for an event matching `predicate`.
    pub fn wait_for_event<F>(
        &mut self,
        timeout: StdDuration,
        mut predicate: F,
    ) -> Result<(), String>
    where
        F: FnMut(&Seen) -> bool,
    {
        let deadline = StdInstant::now() + timeout;
        loop {
            self.pump()?;
            if self.events.iter().any(&mut predicate) {
                return Ok(());
            }
            if self.link.is_closed() {
                return Err(format!(
                    "the peer closed the transport; events {:?}; peer log:\n{}",
                    self.events,
                    self.peer.log_tail()
                ));
            }
            if StdInstant::now() >= deadline {
                return Err(format!(
                    "timed out waiting for an AVRCP event after {timeout:?}; \
                     state {:?}, events {:?}; peer log:\n{}",
                    self.state(),
                    self.events,
                    self.peer.log_tail()
                ));
            }
            thread::sleep(StdDuration::from_millis(1));
        }
    }

    /// Waits until `count` events matching `predicate` have been observed.
    pub fn wait_for_count<F>(
        &mut self,
        timeout: StdDuration,
        count: usize,
        mut predicate: F,
    ) -> Result<(), String>
    where
        F: FnMut(&Seen) -> bool,
    {
        let deadline = StdInstant::now() + timeout;
        loop {
            self.pump()?;
            if self.events.iter().filter(|event| predicate(event)).count() >= count {
                return Ok(());
            }
            if self.link.is_closed() {
                return Err(format!(
                    "the peer closed the transport; events {:?}; peer log:\n{}",
                    self.events,
                    self.peer.log_tail()
                ));
            }
            if StdInstant::now() >= deadline {
                return Err(format!(
                    "timed out waiting for {count} AVRCP events after {timeout:?}; \
                     state {:?}, events {:?}; peer log:\n{}",
                    self.state(),
                    self.events,
                    self.peer.log_tail()
                ));
            }
            thread::sleep(StdDuration::from_millis(1));
        }
    }

    /// Waits for the peer to exit while still servicing the HCI link.
    pub fn finish(&mut self) -> Result<PeerOutcome, String> {
        let deadline = StdInstant::now() + FINISH_TIMEOUT;
        loop {
            if let Err(error) = self.pump() {
                if let Some(outcome) = self.peer.try_finish()? {
                    return Ok(outcome);
                }
                return Err(error);
            }
            if let Some(outcome) = self.peer.try_finish()? {
                return Ok(outcome);
            }
            if StdInstant::now() >= deadline {
                return Err(format!(
                    "the peer did not exit; state {:?}; events {:?}; peer log:\n{}",
                    self.state(),
                    self.events,
                    self.peer.log_tail()
                ));
            }
            thread::sleep(StdDuration::from_millis(5));
        }
    }

    /// Services the link for one iteration.
    pub fn pump(&mut self) -> Result<(), String> {
        let now = self.clock.now();
        let last_command = self.last_command;
        let Self {
            link,
            device,
            events,
            pending_l2cap,
            pending_connects,
            pending_disconnects,
            ..
        } = self;

        let mut failure = None;
        link.service(now, |now, event| {
            match &event {
                CoreEvent::InitFailed { stage, status } => {
                    failure = Some(format!(
                        "HCI initialization failed at {stage:?}: {status:?}"
                    ));
                }
                CoreEvent::ConnectionFailed { addr, status } => {
                    failure = Some(format!("connection to {addr} failed: {status:?}"));
                }
                _ => {}
            }
            if let Some(input) = avrcp_input(event) {
                device.handle_core_event(now, input).map_err(|error| {
                    format!(
                        "the AVRCP profile rejected a core event after `{last_command}`: {error:?}"
                    )
                })?;
            }
            Ok(())
        })?;
        if let Some(error) = failure {
            return Err(error);
        }

        flush_connects(link, pending_connects, now)?;
        flush_disconnects(link, pending_disconnects)?;
        flush_l2cap(link, pending_l2cap)?;
        apply_actions(
            link,
            device,
            now,
            pending_l2cap,
            pending_connects,
            pending_disconnects,
        )?;
        device.handle_timeout(now);
        apply_actions(
            link,
            device,
            now,
            pending_l2cap,
            pending_connects,
            pending_disconnects,
        )?;

        while let Some(event) = device.poll_event() {
            events.push(seen(event));
        }
        Ok(())
    }

    // ---- Controller operations -----------------------------------------

    pub fn unit_info(&mut self) -> Result<(), String> {
        self.last_command = "unit_info";
        let now = self.clock.now();
        self.device
            .controller()?
            .unit_info(now)
            .map_err(|error| format!("cannot read unit info: {error:?}"))
    }

    pub fn subunit_info(&mut self) -> Result<(), String> {
        self.last_command = "subunit_info";
        let now = self.clock.now();
        self.device
            .controller()?
            .subunit_info(now)
            .map_err(|error| format!("cannot read subunit info: {error:?}"))
    }

    pub fn get_capabilities(&mut self, capability: CapabilityId) -> Result<(), String> {
        self.last_command = "get_capabilities";
        let now = self.clock.now();
        self.device
            .controller()?
            .get_capabilities(now, capability)
            .map_err(|error| format!("cannot read capabilities: {error:?}"))
    }

    pub fn get_play_status(&mut self) -> Result<(), String> {
        self.last_command = "get_play_status";
        let now = self.clock.now();
        self.device
            .controller()?
            .get_play_status(now)
            .map_err(|error| format!("cannot read play status: {error:?}"))
    }

    pub fn get_element_attributes(&mut self, attributes: &[u32]) -> Result<(), String> {
        self.last_command = "get_element_attributes";
        let now = self.clock.now();
        self.device
            .controller()?
            .get_element_attributes(now, 0, attributes)
            .map_err(|error| format!("cannot read metadata: {error:?}"))
    }

    pub fn passthrough(
        &mut self,
        operation: PassthroughOperation,
        pressed: bool,
    ) -> Result<(), String> {
        self.last_command = "passthrough";
        let now = self.clock.now();
        self.device
            .controller()?
            .passthrough(now, operation, pressed)
            .map_err(|error| format!("cannot send a passthrough operation: {error:?}"))
    }

    pub fn set_absolute_volume(&mut self, volume: u8) -> Result<(), String> {
        self.last_command = "set_absolute_volume";
        let now = self.clock.now();
        self.device
            .controller()?
            .set_absolute_volume(now, volume)
            .map_err(|error| format!("cannot set the absolute volume: {error:?}"))
    }

    pub fn register_notification(&mut self, event: NotificationEvent) -> Result<(), String> {
        self.last_command = "register_notification";
        let now = self.clock.now();
        self.device
            .controller()?
            .register_notification(now, event, 0)
            .map_err(|error| format!("cannot register a notification: {error:?}"))
    }

    pub fn connect_browsing(&mut self) -> Result<(), String> {
        self.last_command = "connect_browsing";
        let now = self.clock.now();
        self.device
            .controller()?
            .connect_browsing(now)
            .map_err(|error| format!("cannot open the browsing channel: {error:?}"))
    }

    pub fn disconnect_browsing(&mut self) -> Result<(), String> {
        self.last_command = "disconnect_browsing";
        let now = self.clock.now();
        self.device
            .controller()?
            .disconnect_browsing(now)
            .map_err(|error| format!("cannot close the browsing channel: {error:?}"))
    }

    pub fn set_browsed_player(&mut self, player_id: u16) -> Result<(), String> {
        self.last_command = "set_browsed_player";
        let now = self.clock.now();
        self.device
            .controller()?
            .set_browsed_player(now, player_id)
            .map_err(|error| format!("cannot select the browsed player: {error:?}"))
    }

    pub fn get_total_number_of_items(&mut self, scope: u8) -> Result<(), String> {
        self.last_command = "get_total_number_of_items";
        let now = self.clock.now();
        self.device
            .controller()?
            .get_total_number_of_items(now, scope)
            .map_err(|error| format!("cannot read the item count: {error:?}"))
    }

    pub fn disconnect(&mut self) -> Result<(), String> {
        self.last_command = "disconnect";
        let now = self.clock.now();
        self.device
            .disconnect(now)
            .map_err(|error| format!("cannot disconnect AVRCP: {error:?}"))
    }

    // ---- Target operations ---------------------------------------------

    pub fn notify_volume(&mut self, volume: u8) -> Result<(), String> {
        self.last_command = "notify_volume";
        let now = self.clock.now();
        self.device
            .target()?
            .notify_volume(now, volume)
            .map_err(|error| format!("cannot notify the volume: {error:?}"))
    }

    /// Returns the first event matching `predicate`.
    pub fn find<F>(&self, mut predicate: F) -> Option<&Seen>
    where
        F: FnMut(&Seen) -> bool,
    {
        self.events.iter().find(|event| predicate(event))
    }
}

fn browsing_params(browsing: bool) -> L2capChannelParams {
    if browsing {
        L2capChannelParams::enhanced_retransmission(DEFAULT_MTU, ErtmParams::new())
    } else {
        L2capChannelParams::basic(DEFAULT_MTU)
    }
}

fn stack_config(role: AvrcpSessionRole) -> StackConfig {
    let server = match role {
        AvrcpSessionRole::Controller => None,
        AvrcpSessionRole::Target => Some(TARGET_DATABASE),
    };
    StackConfig {
        auto_accept_connections: role == AvrcpSessionRole::Target,
        sdp: SdpConfig {
            server,
            ..SdpConfig::default()
        },
        ..StackConfig::default()
    }
}

fn target_config() -> TargetConfig {
    TargetConfig {
        metadata: MetadataConfig {
            title: b"Title",
            artist: b"Artist",
            album: b"Album",
            genre: b"Rock",
            track_number: 3,
            total_tracks: 9,
        },
        play_status: PlayStatus::Playing,
        track_length_ms: 123_000,
        track_position_ms: 4_000,
        volume: 0x30,
        player_id: 1,
        browsed_player_id: 1,
        uid_counter: 7,
        total_items: 3,
        ..TargetConfig::DEFAULT
    }
}

fn wait_initialized(link: &mut HciLink, clock: &Clock) -> Result<(), String> {
    let deadline = StdInstant::now() + StdDuration::from_secs(10);
    while StdInstant::now() < deadline {
        let now = clock.now();
        link.service(now, |_, _| Ok(()))?;
        if link.stack.is_initialized() {
            return Ok(());
        }
        if link.is_closed() {
            return Err("the peer closed the transport during initialization".into());
        }
    }
    Err(format!(
        "the stack did not initialize; stage {:?}",
        link.stack.init_stage()
    ))
}

fn avrcp_input<'a>(event: CoreEvent<'a>) -> Option<AvrcpInput<'a>> {
    Some(match event {
        CoreEvent::Connected { handle, addr, .. } => AvrcpInput::Connected { handle, addr },
        CoreEvent::Disconnected { handle, reason, .. } => {
            AvrcpInput::Disconnected { handle, reason }
        }
        CoreEvent::L2capChannelRequest { handle, cid, psm } => {
            AvrcpInput::L2capChannelRequest { handle, cid, psm }
        }
        CoreEvent::L2capChannelOpened {
            handle,
            cid,
            psm,
            mtu,
            direction,
        } => AvrcpInput::L2capChannelOpened {
            handle,
            cid,
            psm,
            mtu,
            direction,
        },
        CoreEvent::L2capData { handle, cid, data } => AvrcpInput::L2capData { handle, cid, data },
        CoreEvent::L2capChannelClosed {
            handle,
            cid,
            reason,
        } => AvrcpInput::L2capChannelClosed {
            handle,
            cid,
            reason,
        },
        CoreEvent::L2capTxReady { cid } => AvrcpInput::L2capTxReady { cid },

        CoreEvent::SecurityRequired {
            handle,
            requirements,
            ..
        } => AvrcpInput::SecurityRequired {
            handle,
            requirements,
        },
        CoreEvent::SdpServiceRecord {
            handle,
            record_handle,
            attributes,
        } => AvrcpInput::SdpServiceRecord {
            handle,
            record_handle,
            attributes,
        },
        CoreEvent::SdpComplete {
            handle,
            total_records,
        } => AvrcpInput::SdpComplete {
            handle,
            total_records,
        },
        CoreEvent::SdpMore { handle } => AvrcpInput::SdpMore { handle },
        CoreEvent::SdpError { handle, error } => AvrcpInput::SdpError { handle, error },
        _ => return None,
    })
}

fn flush_connects(
    link: &mut HciLink,
    pending: &mut VecDeque<(ConnHandle, u16, L2capChannelParams)>,
    now: Instant,
) -> Result<(), String> {
    let mut remaining = VecDeque::with_capacity(pending.len());
    while let Some((handle, psm, params)) = pending.pop_front() {
        match link
            .stack
            .l2cap_connect_with_params(now, handle, psm, params)
        {
            Ok(_) | Err(bt_classic_core::Error::NotFound) => {}
            Err(bt_classic_core::Error::WouldBlock) => {
                remaining.push_back((handle, psm, params));
                remaining.extend(pending.drain(..));
                break;
            }
            Err(error) => return Err(format!("outbound L2CAP connect failed: {error:?}")),
        }
    }
    *pending = remaining;
    Ok(())
}

fn flush_disconnects(link: &mut HciLink, pending: &mut Vec<ChannelId>) -> Result<(), String> {
    let mut remaining = Vec::with_capacity(pending.len());
    for cid in pending.drain(..) {
        match link.stack.l2cap_disconnect(cid) {
            Ok(()) | Err(bt_classic_core::Error::NotFound) => {}
            Err(bt_classic_core::Error::WouldBlock) => remaining.push(cid),
            Err(error) => return Err(format!("L2CAP disconnect failed: {error:?}")),
        }
    }
    *pending = remaining;
    Ok(())
}

fn flush_l2cap(
    link: &mut HciLink,
    pending: &mut VecDeque<(ChannelId, Vec<u8>)>,
) -> Result<(), String> {
    let mut remaining = VecDeque::with_capacity(pending.len());
    while let Some((cid, data)) = pending.pop_front() {
        match link.stack.l2cap_send(cid, &data) {
            Ok(()) | Err(bt_classic_core::Error::NotFound) => {}
            Err(bt_classic_core::Error::WouldBlock) => {
                remaining.push_back((cid, data));
                remaining.extend(pending.drain(..));
                break;
            }
            Err(bt_classic_core::Error::UnexpectedEvent) => {
                // The peer can close the channel while a response is queued.
            }
            Err(error) => return Err(format!("L2CAP send failed: {error:?}")),
        }
    }
    *pending = remaining;
    Ok(())
}

fn apply_actions(
    link: &mut HciLink,
    device: &mut Device,
    now: Instant,
    pending_l2cap: &mut VecDeque<(ChannelId, Vec<u8>)>,
    pending_connects: &mut VecDeque<(ConnHandle, u16, L2capChannelParams)>,
    pending_disconnects: &mut Vec<ChannelId>,
) -> Result<(), String> {
    while let Some(action) = device.poll_action() {
        match action {
            AvrcpAction::SdpConnect { handle } => {
                let _ = link.stack.sdp_connect(now, handle);
            }
            AvrcpAction::SdpSearch {
                handle,
                pattern,
                attributes,
                max_bytes,
            } => {
                let _ = link
                    .stack
                    .sdp_search_attributes(handle, pattern, attributes, max_bytes);
            }
            AvrcpAction::SdpContinue { handle } => {
                let _ = link.stack.sdp_continue(handle);
            }
            AvrcpAction::SdpDisconnect { handle } => {
                let _ = link.stack.sdp_disconnect(handle);
            }
            AvrcpAction::L2capConnect {
                handle,
                psm,
                params,
            } => match link
                .stack
                .l2cap_connect_with_params(now, handle, psm, params)
            {
                Ok(_) | Err(bt_classic_core::Error::NotFound) => {}
                Err(bt_classic_core::Error::WouldBlock) => {
                    pending_connects.push_back((handle, psm, params));
                }
                Err(error) => return Err(format!("outbound L2CAP connect failed: {error:?}")),
            },
            AvrcpAction::L2capAccept { cid, params } => {
                link.stack
                    .l2cap_accept_with_params(cid, params)
                    .map_err(|error| format!("inbound L2CAP accept failed: {error:?}"))?;
            }
            AvrcpAction::L2capReject { cid, result } => {
                let _ = link.stack.l2cap_reject(cid, result);
            }
            AvrcpAction::L2capSend { cid, data } => {
                match link.stack.l2cap_send(cid, data) {
                    Ok(()) | Err(bt_classic_core::Error::NotFound) => {}
                    Err(bt_classic_core::Error::WouldBlock) => {
                        pending_l2cap.push_back((cid, data.to_vec()));
                    }
                    Err(bt_classic_core::Error::UnexpectedEvent) => {
                        // The channel closed while the frame was queued.
                    }
                    Err(error) => return Err(format!("L2CAP send failed: {error:?}")),
                }
            }
            AvrcpAction::L2capDisconnect { cid } => match link.stack.l2cap_disconnect(cid) {
                Ok(()) | Err(bt_classic_core::Error::NotFound) => {}
                Err(bt_classic_core::Error::WouldBlock) => pending_disconnects.push(cid),
                Err(error) => return Err(format!("L2CAP disconnect failed: {error:?}")),
            },
        }
    }
    Ok(())
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    needle.is_empty()
        || haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn require_peer_fields(outcome: &PeerOutcome, fields: &[(&str, &str)]) -> Result<(), String> {
    outcome.require_success()?;
    if !outcome.bool("avrcp_valid")? {
        return Err(format!(
            "the peer rejected the AVRCP session: {:?}; result: {:?}; peer log:\n{}",
            outcome.text("error"),
            outcome.fields,
            outcome.log_tail
        ));
    }
    for (field, description) in fields {
        if !outcome.bool(field)? {
            return Err(format!(
                "the peer did not observe {description} ({field}); error: {:?}; \
                 result: {:?}; peer log:\n{}",
                outcome.text("error"),
                outcome.fields,
                outcome.log_tail
            ));
        }
    }
    Ok(())
}

/// Runs our Controller against a peer Target.
pub fn controller_drives_a_peer_target(capabilities: AvrcpCapabilities) -> Result<(), String> {
    let mut harness = AvrcpHarness::start(AvrcpSessionRole::Controller, capabilities.browsing)?;
    harness.wait_for_connected()?;

    let version = harness.peer_version().unwrap_or(0);
    if version < 0x0100 {
        return Err(format!(
            "the peer advertised AVRCP version {version:#06x} instead of 1.x"
        ));
    }
    if harness.peer_features().unwrap_or(0) == 0 {
        return Err("the peer advertised no AVRCP supported features".into());
    }

    if capabilities.unit_info {
        harness.unit_info()?;
        harness.wait_for_event(EVENT_TIMEOUT, |event| {
            matches!(event, Seen::UnitInfo { .. })
        })?;
        harness.subunit_info()?;
        harness.wait_for_event(EVENT_TIMEOUT, |event| {
            matches!(event, Seen::SubunitInfo { .. })
        })?;
    }

    harness.get_capabilities(CapabilityId::Events)?;
    harness.wait_for_event(EVENT_TIMEOUT, |event| {
        matches!(
            event,
            Seen::Capabilities {
                capability: 0x03,
                ..
            }
        )
    })?;
    let events = match harness.find(|event| {
        matches!(
            event,
            Seen::Capabilities {
                capability: 0x03,
                ..
            }
        )
    }) {
        Some(Seen::Capabilities { data, .. }) => data.clone(),
        _ => Vec::new(),
    };
    if !events.contains(&0x01) || !events.contains(&0x0d) {
        return Err(format!(
            "the peer did not advertise the playback-status and volume events: {events:?}"
        ));
    }

    if capabilities.company_ids {
        harness.get_capabilities(CapabilityId::CompanyId)?;
        harness.wait_for_event(EVENT_TIMEOUT, |event| {
            matches!(
                event,
                Seen::Capabilities {
                    capability: 0x02,
                    ..
                }
            )
        })?;
        let companies = match harness.find(|event| {
            matches!(
                event,
                Seen::Capabilities {
                    capability: 0x02,
                    ..
                }
            )
        }) {
            Some(Seen::Capabilities { data, .. }) => data.clone(),
            _ => Vec::new(),
        };
        if !contains(&companies, &[0x00, 0x19, 0x58]) {
            return Err(format!(
                "the peer did not advertise the Bluetooth SIG company id: {companies:?}"
            ));
        }
    }

    harness.get_play_status()?;
    harness.wait_for_event(EVENT_TIMEOUT, |event| {
        matches!(event, Seen::PlayStatus(PlayStatus::Playing))
    })?;

    if capabilities.metadata {
        harness.get_element_attributes(&[MEDIA_ATTRIBUTE_TITLE, MEDIA_ATTRIBUTE_ARTIST])?;
        harness.wait_for_event(
            EVENT_TIMEOUT,
            |event| matches!(event, Seen::Metadata(attributes) if contains(attributes, b"Title")),
        )?;
    }

    harness.passthrough(PassthroughOperation::Play, true)?;
    harness.wait_for_event(EVENT_TIMEOUT, |event| {
        matches!(
            event,
            Seen::Passthrough {
                operation: PassthroughOperation::Play,
                pressed: true,
            }
        )
    })?;
    harness.passthrough(PassthroughOperation::Play, false)?;
    harness.wait_for_event(EVENT_TIMEOUT, |event| {
        matches!(
            event,
            Seen::Passthrough {
                operation: PassthroughOperation::Play,
                pressed: false,
            }
        )
    })?;

    harness.register_notification(NotificationEvent::VolumeChanged)?;
    harness.wait_for_event(EVENT_TIMEOUT, |event| {
        matches!(event, Seen::Notification(NotificationEvent::VolumeChanged))
    })?;
    harness.set_absolute_volume(0x42)?;
    harness.wait_for_event(EVENT_TIMEOUT, |event| matches!(event, Seen::Volume(0x42)))?;
    harness.wait_for_count(EVENT_TIMEOUT, 2, |event| {
        matches!(event, Seen::Notification(NotificationEvent::VolumeChanged))
    })?;

    if capabilities.browsing {
        harness.connect_browsing()?;
        harness.wait_for_event(CONNECT_TIMEOUT, |event| {
            matches!(event, Seen::BrowsingConnected)
        })?;

        harness.set_browsed_player(1)?;
        harness.wait_for_event(EVENT_TIMEOUT, |event| {
            matches!(
                event,
                Seen::BrowsingResponse {
                    pdu: PDU_SET_BROWSED_PLAYER,
                    status: AvrcpStatus::Success,
                    uid_counter: 7,
                    item_count: 3,
                }
            )
        })?;

        harness.get_total_number_of_items(SCOPE_MEDIA_PLAYER)?;
        harness.wait_for_event(EVENT_TIMEOUT, |event| {
            matches!(
                event,
                Seen::BrowsingResponse {
                    pdu: PDU_GET_TOTAL_NUMBER_OF_ITEMS,
                    status: AvrcpStatus::Success,
                    uid_counter: 7,
                    item_count: 3,
                }
            )
        })?;

        harness.disconnect_browsing()?;
        harness.wait_for_event(EVENT_TIMEOUT, |event| {
            matches!(event, Seen::BrowsingDisconnected)
        })?;
    }

    harness.disconnect()?;
    harness.wait_for_event(EVENT_TIMEOUT, |event| matches!(event, Seen::Disconnected))?;

    if harness.device.protocol_errors() != 0 {
        return Err(format!(
            "the profile reported {} protocol errors; events {:?}",
            harness.device.protocol_errors(),
            harness.events()
        ));
    }

    let outcome = harness.finish()?;
    // Capability, play-status, and metadata responses are asserted directly on
    // the Rust side. A peer Target answers those queries inside its own AVRCP
    // stack, so not every peer exposes them as application-visible results.
    let mut fields = vec![
        ("avrcp_connected", "the AVCTP connection"),
        ("avrcp_passthrough", "a passthrough operation"),
        ("avrcp_volume", "an absolute-volume change"),
        ("avrcp_notification_update", "a notification update"),
    ];
    if capabilities.browsing {
        fields.push(("avrcp_browsing", "the browsing channel"));
    }
    require_peer_fields(&outcome, &fields)
}

/// Runs our Target against a peer Controller.
pub fn target_serves_a_peer_controller(capabilities: AvrcpCapabilities) -> Result<(), String> {
    let mut harness = AvrcpHarness::start(AvrcpSessionRole::Target, capabilities.browsing)?;
    harness.wait_for_connected()?;

    if capabilities.browsing {
        harness.wait_for_event(CONNECT_TIMEOUT, |event| {
            matches!(event, Seen::BrowsingConnected)
        })?;
    }

    harness.wait_for_event(EVENT_TIMEOUT, |event| {
        matches!(
            event,
            Seen::Passthrough {
                operation: PassthroughOperation::Play,
                pressed: true,
            }
        )
    })?;

    harness.wait_for_event(EVENT_TIMEOUT, |event| matches!(event, Seen::Volume(_)))?;
    let volume = harness
        .find(|event| matches!(event, Seen::Volume(_)))
        .and_then(|event| match event {
            Seen::Volume(volume) => Some(*volume),
            _ => None,
        })
        .ok_or_else(|| "the peer did not set an absolute volume".to_string())?;
    harness.notify_volume(volume)?;

    if capabilities.browsing {
        harness.wait_for_event(EVENT_TIMEOUT, |event| {
            matches!(event, Seen::BrowsingDisconnected)
        })?;
    }

    harness.wait_for_event(EVENT_TIMEOUT, |event| matches!(event, Seen::Disconnected))?;

    if harness.device.protocol_errors() != 0 {
        return Err(format!(
            "the profile reported {} protocol errors; events {:?}",
            harness.device.protocol_errors(),
            harness.events()
        ));
    }

    let outcome = harness.finish()?;
    let mut fields = vec![
        ("avrcp_connected", "the AVCTP connection"),
        ("avrcp_passthrough", "a passthrough operation"),
        ("avrcp_volume", "an absolute-volume change"),
        ("avrcp_notification", "a notification registration"),
        ("avrcp_notification_update", "a notification update"),
    ];
    if capabilities.metadata {
        fields.push(("avrcp_metadata", "a metadata query"));
    }
    if capabilities.browsing {
        fields.push(("avrcp_browsing", "the browsing channel"));
    }
    require_peer_fields(&outcome, &fields)
}
