//! Shared harness for the live PAN/BNEP interoperability tests.
//!
//! Each test spawns a BTstack PAN peer, brings up a real HCI link, and drives
//! our [`Pan`] facade in either the PANU or the NAP/GN role. Both sides then
//! exchange a deterministic sequence of Ethernet frames. The sequence mixes
//! general frames with all three compressed forms, and one frame is larger than
//! the rest to exercise a larger L2CAP SDU. (The shared live host reassembles
//! into a 672-octet L2CAP buffer, so ACL-MTU fragmentation stays covered by the
//! in-process suite, as it does for the other profiles.)
//!
//! The peer also issues a network-type and a multicast filter request, and our
//! side answers them, rejects outbound frames that the filters exclude, and
//! issues its own filter requests so BTstack's responses are checked.
#![allow(dead_code)]

use std::os::unix::net::UnixStream;
use std::thread;
use std::time::{Duration as StdDuration, Instant as StdInstant};

use bt_classic_core::{
    DefaultHost, Event as CoreEvent, HostConfig, L2capAction, OwnerId, PendingSdp, ScanEnable,
    SdpConfig, SecurityRequirements, sdp_services,
};
use bt_classic_pan::{
    EthernetFrame, FilterResponse, MacAddr, MulticastRange, NET_PROTOCOL_ARP, NET_PROTOCOL_IPV4,
    NetTypeRange, Pan, PanConfig, PanEvent, PanRole, SetupResponse,
    sdp::{GN_SERVICE, NAP_SERVICE},
};
use bt_core::{BdAddr, ConnHandle, Error as CoreError, Instant, Status};

use super::interop::{
    Clock, HciLink, PEER_ADDR, Peer, PeerOptions, PeerOutcome, PeerRole, PeerScenario, PeerTuning,
    RUST_ADDR, wait_initialized,
};

/// The number of frames each side sends. It is also the peer's `--packets`.
pub const PAN_FRAMES: u32 = 8;

const PAN_FRAME_BYTES: usize = 64;
const PAN_LARGE_FRAME_INDEX: usize = 3;
/// The shared live host's L2CAP reassembly buffer is 672 octets, so this is
/// the largest frame that fits while still exercising a larger SDU.
const PAN_LARGE_FRAME_BYTES: usize = 640;

/// The Ethernet source BTstack uses for explicit (general or source-only)
/// frames. It is deliberately not the peer's BD_ADDR so BTstack picks the
/// intended compressed form.
const PAN_PEER_MAC: MacAddr = MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x0a]);
/// The Ethernet source our side uses for every outbound frame.
const PAN_RUST_MAC: MacAddr = MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x0b]);
/// A unicast destination that is neither link endpoint, forcing a general
/// frame.
const PAN_ALT_MAC_1: MacAddr = MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x0c]);
/// A second unicast destination used by the compressed destination-only form.
const PAN_ALT_MAC_2: MacAddr = MacAddr::new([0x02, 0x00, 0x00, 0x00, 0x00, 0x0d]);

/// The Ethernet address of our link endpoint (the displayed local BD_ADDR).
const PAN_RUST_LOCAL_MAC: MacAddr = display_mac(RUST_ADDR);
/// The Ethernet address of BTstack's link endpoint.
const PAN_PEER_LOCAL_MAC: MacAddr = display_mac(PEER_ADDR);

const PAN_NET_FILTER: NetTypeRange = NetTypeRange {
    start: NET_PROTOCOL_IPV4,
    end: NET_PROTOCOL_IPV4,
};
const PAN_MULTICAST_FILTER: MulticastRange = MulticastRange {
    start: MacAddr::new([0x01, 0x00, 0x5e, 0x00, 0x00, 0x00]),
    end: MacAddr::new([0x01, 0x00, 0x5e, 0x7f, 0xff, 0xff]),
};

const CONNECT_TIMEOUT: StdDuration = StdDuration::from_secs(20);
const EVENT_TIMEOUT: StdDuration = StdDuration::from_secs(30);
const FINISH_TIMEOUT: StdDuration = StdDuration::from_secs(40);
const PEER_DURATION: StdDuration = StdDuration::from_secs(60);

type Session = Pan<2, 1691, 16, 32, 8, 8>;

/// The Ethernet MAC for a BD_ADDR, in the conventional displayed byte order.
const fn display_mac(addr: BdAddr) -> MacAddr {
    let octets = addr.octets();
    MacAddr::new([
        octets[5], octets[4], octets[3], octets[2], octets[1], octets[0],
    ])
}

fn frame_len(index: usize) -> usize {
    if index == PAN_LARGE_FRAME_INDEX {
        PAN_LARGE_FRAME_BYTES
    } else {
        PAN_FRAME_BYTES
    }
}

/// The deterministic payload both sides send for frame `index`.
fn frame_payload(index: usize) -> Vec<u8> {
    (0..frame_len(index))
        .map(|offset| ((index * 37 + offset) & 0xff) as u8)
        .collect()
}

/// The address pair our facade should report after resolving BTstack's
/// compressed header for frame `index`.
///
/// BTstack omits an address when it equals the link endpoint (destination is
/// the remote BD_ADDR, source is the local BD_ADDR), matching Linux/BlueZ.
fn expected_addresses(index: usize) -> (MacAddr, MacAddr) {
    match index % 8 {
        // Destination-only: the source resolves to the peer's BD_ADDR.
        2 | 6 => (PAN_ALT_MAC_2, PAN_PEER_LOCAL_MAC),
        // Source-only: the destination resolves to our local BD_ADDR.
        1 | 5 => (PAN_RUST_LOCAL_MAC, PAN_PEER_MAC),
        // Both addresses omitted: the link endpoints.
        4 => (PAN_RUST_LOCAL_MAC, PAN_PEER_LOCAL_MAC),
        // General frame.
        _ => (PAN_ALT_MAC_1, PAN_PEER_MAC),
    }
}

fn expected_peer_bytes() -> u32 {
    (0..PAN_FRAMES as usize)
        .map(|index| 14 + frame_len(index))
        .sum::<usize>() as u32
}

/// An owned application event, so assertions outlive the borrowed payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PanApp {
    Connected(PanRole),
    Frame {
        destination: MacAddr,
        source: MacAddr,
        protocol: u16,
        payload: Vec<u8>,
    },
    FilterChanged,
    FilterResponse {
        multicast: bool,
        code: FilterResponse,
    },
    SetupFailed(SetupResponse),
    Disconnected(Status),
    SecurityRequired,
    Error(bt_classic_pan::Error),
}

impl PanApp {
    fn from_event(event: PanEvent<'_>) -> Self {
        match event {
            PanEvent::Connected { peer_role, .. } => Self::Connected(peer_role),
            PanEvent::Frame { frame, .. } => Self::Frame {
                destination: frame.destination,
                source: frame.source,
                protocol: frame.protocol,
                payload: frame.payload.to_vec(),
            },
            PanEvent::FilterChanged { .. } => Self::FilterChanged,
            PanEvent::FilterResponse {
                multicast, code, ..
            } => Self::FilterResponse { multicast, code },
            PanEvent::SetupFailed { code, .. } => Self::SetupFailed(code),
            PanEvent::Disconnected { reason, .. } => Self::Disconnected(reason),
            PanEvent::SecurityRequired { .. } => Self::SecurityRequired,
            PanEvent::Error(error) => Self::Error(error),
        }
    }
}

/// A spawned PAN peer together with our facade and HCI link.
pub struct PanHarness {
    pub peer: Peer,
    pub link: HciLink,
    pub clock: Clock,
    pub pan: Box<Session>,
    our_role: PanRole,
    events: Vec<PanApp>,
    handle: Option<ConnHandle>,
    connect_started: bool,
    pending_sdp: PendingSdp,
}

impl PanHarness {
    /// Spawns the peer, brings up the HCI link, and starts the facade.
    pub fn start(
        our_role: PanRole,
        peer_role: PeerRole,
        pan_destination: Option<PeerRole>,
    ) -> Result<Self, String> {
        let clock = Clock::new();
        let mut tuning = PeerTuning::default();
        if let Some(destination) = pan_destination {
            tuning = tuning.pan_destination(destination);
        }
        let mut peer = Peer::spawn(PeerOptions {
            role: peer_role,
            scenario: PeerScenario::PanSession,
            packets: PAN_FRAMES,
            duration: PEER_DURATION,
            wideband: false,
            acl_mtu: None,
            tuning,
        })
        .map_err(|error| format!("spawn peer: {error}"))?;
        peer.wait_ready(StdDuration::from_secs(20))?;

        let stream = UnixStream::connect(peer.socket_path())
            .map_err(|error| format!("connect to peer HCI socket: {error}"))?;
        let mut link = HciLink::new(stream, DefaultHost::new(host_config(our_role)))
            .map_err(|error| format!("wrap HCI socket: {error}"))?;
        link.stack.init(clock.now());
        wait_initialized(&mut link, &clock, StdDuration::from_secs(10))?;

        let peer_pan_role =
            pan_role(peer_role).ok_or_else(|| format!("{peer_role:?} is not a PAN role"))?;
        let mut pan = Box::new(
            Session::new(PanConfig {
                role: our_role,
                peer_role: match our_role {
                    PanRole::Panu => peer_pan_role,
                    PanRole::Nap | PanRole::Gn => PanRole::Panu,
                },
                security: Some(SecurityRequirements::NONE),
                ..PanConfig::default()
            })
            .map_err(|error| format!("create the PAN facade: {error:?}"))?,
        );
        pan.register_psms(&mut link.stack, OwnerId::UNOWNED)
            .map_err(|error| format!("register the BNEP PSM: {error:?}"))?;
        if our_role != PanRole::Panu {
            pan.listen(clock.now())
                .map_err(|error| format!("start accepting BNEP channels: {error:?}"))?;
        }

        let mut harness = Self {
            peer,
            link,
            clock,
            pan,
            our_role,
            events: Vec::new(),
            handle: None,
            connect_started: false,
            pending_sdp: PendingSdp::new(),
        };

        // The shared link helper discards application events during
        // initialization, so feed the controller's local address explicitly.
        harness.feed_ready()?;
        harness
            .peer
            .signal_rust_ready()
            .map_err(|error| format!("signal rust ready: {error}"))?;

        if our_role == PanRole::Panu {
            harness
                .link
                .stack
                .connect(harness.clock.now(), PEER_ADDR)
                .map_err(|error| format!("cannot page the peer: {error:?}"))?;
        }

        Ok(harness)
    }

    fn feed_ready(&mut self) -> Result<(), String> {
        self.pan
            .handle_core_event(
                self.clock.now(),
                &CoreEvent::Ready {
                    bd_addr: RUST_ADDR,
                    acl_mtu: 1024,
                },
            )
            .map_err(|error| format!("PAN rejected Event::Ready: {error:?}"))
    }

    /// Returns the application events observed so far.
    pub fn events(&self) -> &[PanApp] {
        &self.events
    }

    /// Returns the ACL connection handle, once known.
    pub const fn handle(&self) -> Option<ConnHandle> {
        self.handle
    }

    /// Waits until the BNEP setup handshake completed.
    pub fn wait_for_connected(&mut self) -> Result<(), String> {
        self.wait_until(CONNECT_TIMEOUT, |harness| {
            harness
                .events
                .iter()
                .any(|event| matches!(event, PanApp::Connected(_)))
        })
    }

    /// Returns the peer role reported by the setup handshake.
    pub fn connected_peer_role(&self) -> Option<PanRole> {
        self.events.iter().find_map(|event| match event {
            PanApp::Connected(role) => Some(*role),
            _ => None,
        })
    }

    /// Waits until `frames` frames and `filters` filter changes were observed.
    pub fn wait_for_frames_and_filters(
        &mut self,
        frames: usize,
        filters: usize,
    ) -> Result<(), String> {
        self.wait_until(EVENT_TIMEOUT, |harness| {
            harness.frame_count() >= frames && harness.filter_changed_count() >= filters
        })
    }

    /// Waits until the peer answered both of our filter requests.
    pub fn wait_for_filter_responses(&mut self, responses: usize) -> Result<(), String> {
        self.wait_until(EVENT_TIMEOUT, |harness| {
            harness.filter_response_count() >= responses
        })
    }

    /// Validates that BTstack accepted one network-type and one multicast
    /// filter request.
    pub fn validate_filter_responses(&self) -> Result<(), String> {
        let mut net_type = false;
        let mut multicast = false;
        for event in &self.events {
            if let PanApp::FilterResponse {
                multicast: is_multicast,
                code,
            } = event
            {
                if code != &FilterResponse::Success {
                    return Err(format!("the peer rejected a filter request: {code:?}"));
                }
                if *is_multicast {
                    multicast = true;
                } else {
                    net_type = true;
                }
            }
        }
        if !net_type || !multicast {
            return Err(format!(
                "the peer answered network-type={net_type} and multicast={multicast}"
            ));
        }
        Ok(())
    }

    /// Waits until the BNEP channel reports `Disconnected`.
    pub fn wait_for_disconnected(&mut self) -> Result<(), String> {
        self.wait_until(EVENT_TIMEOUT, |harness| {
            harness
                .events
                .iter()
                .any(|event| matches!(event, PanApp::Disconnected(_)))
        })
    }

    /// Validates every frame BTstack sent, including the compressed forms.
    pub fn validate_peer_frames(&self) -> Result<(), String> {
        let frames = self.frames();
        if frames.len() != PAN_FRAMES as usize {
            return Err(format!(
                "the peer sent {} frames instead of {}",
                frames.len(),
                PAN_FRAMES
            ));
        }
        for (index, (destination, source, protocol, payload)) in frames.into_iter().enumerate() {
            let (expected_destination, expected_source) = expected_addresses(index);
            if destination != expected_destination || source != expected_source {
                return Err(format!(
                    "frame {index} resolved to {destination:?} -> {source:?}, \
                     expected {expected_destination:?} -> {expected_source:?}"
                ));
            }
            if protocol != NET_PROTOCOL_IPV4 {
                return Err(format!(
                    "frame {index} carried protocol 0x{protocol:04x} instead of IPv4"
                ));
            }
            let expected = frame_payload(index);
            if payload != expected.as_slice() {
                return Err(format!("frame {index} payload did not match"));
            }
        }
        Ok(())
    }

    /// Validates the filters BTstack asked us to apply.
    pub fn validate_peer_filters(&self) -> Result<(), String> {
        let handle = self
            .handle
            .ok_or_else(|| "the ACL link disappeared".to_string())?;
        let net = self
            .pan
            .peer_net_type_filters(handle)
            .ok_or_else(|| "no network-type filter state".to_string())?;
        if net != [PAN_NET_FILTER] {
            return Err(format!(
                "the peer network-type filter was {net:?}, expected {PAN_NET_FILTER:?}"
            ));
        }
        let multicast = self
            .pan
            .peer_multicast_filters(handle)
            .ok_or_else(|| "no multicast filter state".to_string())?;
        if multicast != [PAN_MULTICAST_FILTER] {
            return Err(format!(
                "the peer multicast filter was {multicast:?}, expected {PAN_MULTICAST_FILTER:?}"
            ));
        }
        Ok(())
    }

    /// Sends one deterministic outbound frame.
    pub fn send_frame(&mut self, index: usize) -> Result<(), String> {
        let handle = self
            .handle
            .ok_or_else(|| "the ACL link disappeared before sending".to_string())?;
        let payload = frame_payload(index);
        self.pan
            .send(
                self.clock.now(),
                handle,
                EthernetFrame {
                    destination: PAN_PEER_MAC,
                    source: PAN_RUST_MAC,
                    protocol: NET_PROTOCOL_IPV4,
                    payload: &payload,
                },
            )
            .map_err(|error| format!("cannot send frame {index}: {error:?}"))?;
        self.wait_until(EVENT_TIMEOUT, |harness| {
            harness.pan.tx_is_empty() && !harness.link.has_pending_sends()
        })
    }

    /// Sends the deterministic payload sequence and waits for the TX queue.
    pub fn send_frames(&mut self) -> Result<(), String> {
        for index in 0..PAN_FRAMES as usize {
            self.send_frame(index)?;
        }
        Ok(())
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
                    "the peer did not exit; role {:?}; peer log:\n{}",
                    self.our_role,
                    self.peer.log_tail()
                ));
            }
            thread::sleep(StdDuration::from_millis(5));
        }
    }

    fn frame_count(&self) -> usize {
        self.frames().len()
    }

    fn frames(&self) -> Vec<(MacAddr, MacAddr, u16, &[u8])> {
        self.events
            .iter()
            .filter_map(|event| match event {
                PanApp::Frame {
                    destination,
                    source,
                    protocol,
                    payload,
                } => Some((*destination, *source, *protocol, payload.as_slice())),
                _ => None,
            })
            .collect()
    }

    fn filter_changed_count(&self) -> usize {
        self.events
            .iter()
            .filter(|event| matches!(event, PanApp::FilterChanged))
            .count()
    }

    fn filter_response_count(&self) -> usize {
        self.events
            .iter()
            .filter(|event| matches!(event, PanApp::FilterResponse { .. }))
            .count()
    }

    /// Services the link and the facade for one iteration.
    pub fn pump(&mut self) -> Result<(), String> {
        let now = self.clock.now();
        let Self {
            link,
            pan,
            events,
            handle,
            our_role,
            connect_started,
            pending_sdp,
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
                CoreEvent::Connected {
                    handle: connection, ..
                } => {
                    *handle = Some(*connection);
                }
                _ => {}
            }
            pan.handle_core_event(now, &event)
                .map_err(|error| format!("the PAN profile rejected a core event: {error:?}"))?;
            Ok(())
        })?;
        if let Some(failure) = failure {
            return Err(failure);
        }

        if *our_role == PanRole::Panu
            && !*connect_started
            && let Some(handle) = *handle
        {
            pan.connect(now, handle)
                .map_err(|error| format!("cannot start PAN discovery: {error:?}"))?;
            *connect_started = true;
        }

        link.pending.retry(&mut link.stack, now)?;
        pending_sdp
            .retry(&mut link.stack, now)
            .map_err(|error| format!("cannot retry SDP: {error:?}"))?;
        apply_actions(link, pan.as_mut(), pending_sdp, now)?;
        pan.handle_timeout(now);
        link.pending.retry(&mut link.stack, now)?;
        pending_sdp
            .retry(&mut link.stack, now)
            .map_err(|error| format!("cannot retry SDP: {error:?}"))?;
        apply_actions(link, pan.as_mut(), pending_sdp, now)?;

        let mut profile_error = None;
        while let Some(event) = pan.poll_event() {
            let record = PanApp::from_event(event);
            if let PanApp::Error(error) = record {
                profile_error = Some(error);
            }
            events.push(record);
        }
        if let Some(error) = profile_error {
            return Err(format!("the PAN profile reported an error: {error:?}"));
        }
        Ok(())
    }

    fn wait_until<F>(&mut self, timeout: StdDuration, mut predicate: F) -> Result<(), String>
    where
        F: FnMut(&Self) -> bool,
    {
        let deadline = StdInstant::now() + timeout;
        loop {
            self.pump()?;
            if predicate(self) {
                return Ok(());
            }
            if self.link.is_closed() {
                return Err(format!(
                    "the peer closed the transport; peer log:\n{}",
                    self.peer.log_tail()
                ));
            }
            if StdInstant::now() >= deadline {
                return Err(format!(
                    "timed out after {timeout:?}; events: {:?}; peer log:\n{}",
                    self.events,
                    self.peer.log_tail()
                ));
            }
            thread::sleep(StdDuration::from_millis(1));
        }
    }
}

fn pan_role(role: PeerRole) -> Option<PanRole> {
    match role {
        PeerRole::Panu => Some(PanRole::Panu),
        PeerRole::Nap => Some(PanRole::Nap),
        PeerRole::Gn => Some(PanRole::Gn),
        _ => None,
    }
}

fn host_config(role: PanRole) -> HostConfig {
    match role {
        PanRole::Panu => HostConfig::default(),
        PanRole::Nap => HostConfig {
            scan_enable: ScanEnable::Page,
            auto_accept_connections: true,
            sdp: SdpConfig {
                services: sdp_services![NAP_SERVICE],
                ..SdpConfig::default()
            },
            ..HostConfig::default()
        },
        PanRole::Gn => HostConfig {
            scan_enable: ScanEnable::Page,
            auto_accept_connections: true,
            sdp: SdpConfig {
                services: sdp_services![GN_SERVICE],
                ..SdpConfig::default()
            },
            ..HostConfig::default()
        },
    }
}

fn apply_actions(
    link: &mut HciLink,
    pan: &mut Session,
    pending_sdp: &mut PendingSdp,
    now: Instant,
) -> Result<(), String> {
    while let Some(action) = pan.poll_action() {
        match action {
            L2capAction::SdpConnect { handle } => pending_sdp
                .connect(&mut link.stack, now, handle)
                .map_err(|error| format!("cannot open the SDP channel: {error:?}"))?,
            L2capAction::SdpDisconnect { handle } => pending_sdp
                .disconnect(&mut link.stack, handle)
                .map_err(|error| format!("cannot close the SDP channel: {error:?}"))?,
            L2capAction::SdpSearch {
                handle,
                pattern,
                attributes,
                max_bytes,
            } => {
                if let Err(error) = link
                    .stack
                    .sdp_search_attributes(handle, pattern, attributes, max_bytes)
                    && error != CoreError::WouldBlock
                {
                    return Err(format!("SDP search failed: {error:?}"));
                }
            }
            L2capAction::SdpContinue { handle } => {
                if let Err(error) = link.stack.sdp_continue(handle)
                    && error != CoreError::WouldBlock
                {
                    return Err(format!("SDP continue failed: {error:?}"));
                }
            }
            other => link.apply(now, other)?,
        }
    }
    Ok(())
}

fn run_session(
    our_role: PanRole,
    peer_role: PeerRole,
    pan_destination: Option<PeerRole>,
) -> Result<(), String> {
    let mut harness = PanHarness::start(our_role, peer_role, pan_destination)?;
    harness.wait_for_connected()?;

    let expected_peer_role = if our_role == PanRole::Panu {
        pan_role(peer_role).ok_or_else(|| format!("{peer_role:?} is not a PAN role"))?
    } else {
        PanRole::Panu
    };
    let actual_peer_role = harness
        .connected_peer_role()
        .ok_or_else(|| "the setup handshake did not report a peer role".to_string())?;
    if actual_peer_role != expected_peer_role {
        return Err(format!(
            "the setup handshake reported {actual_peer_role:?}, expected {expected_peer_role:?}"
        ));
    }

    harness.wait_for_frames_and_filters(PAN_FRAMES as usize, 2)?;
    harness.validate_peer_frames()?;
    harness.validate_peer_filters()?;

    // The peer's network-type and multicast filters must reject outbound
    // frames before they reach L2CAP.
    let handle = harness
        .handle
        .ok_or_else(|| "the ACL link disappeared".to_string())?;
    let now = harness.clock.now();
    let arp = harness.pan.send(
        now,
        handle,
        EthernetFrame {
            destination: PAN_PEER_MAC,
            source: PAN_RUST_MAC,
            protocol: NET_PROTOCOL_ARP,
            payload: b"filtered arp",
        },
    );
    if arp != Err(bt_classic_pan::Error::Filtered) {
        return Err(format!(
            "the network-type filter did not reject ARP: {arp:?}"
        ));
    }
    let multicast_outside = MacAddr::new([0x01, 0x00, 0x5e, 0x80, 0x00, 0x01]);
    let filtered = harness.pan.send(
        now,
        handle,
        EthernetFrame {
            destination: multicast_outside,
            source: PAN_RUST_MAC,
            protocol: NET_PROTOCOL_IPV4,
            payload: b"filtered multicast",
        },
    );
    if filtered != Err(bt_classic_pan::Error::Filtered) {
        return Err(format!(
            "the multicast filter did not reject an out-of-range address: {filtered:?}"
        ));
    }

    // Our own filter requests must reach BTstack and be acknowledged.
    harness
        .pan
        .set_net_type_filter(now, handle, &[PAN_NET_FILTER])
        .map_err(|error| format!("cannot request the network-type filter: {error:?}"))?;
    harness
        .pan
        .set_multicast_filter(now, handle, &[PAN_MULTICAST_FILTER])
        .map_err(|error| format!("cannot request the multicast filter: {error:?}"))?;
    harness.wait_for_filter_responses(2)?;
    harness.validate_filter_responses()?;

    harness.send_frames()?;

    // The frames are ordered before the L2CAP disconnect, so the peer sees
    // them even though our side closes the channel immediately after.
    let now = harness.clock.now();
    harness
        .pan
        .disconnect(now, handle)
        .map_err(|error| format!("cannot close the BNEP channel: {error:?}"))?;
    harness.wait_for_disconnected()?;

    let outcome = harness.finish()?;
    assert_peer_result(&outcome, peer_role)
}

fn assert_peer_result(outcome: &PeerOutcome, peer_role: PeerRole) -> Result<(), String> {
    outcome.require_success()?;
    let expected_role = match peer_role {
        PeerRole::Panu => "panu",
        PeerRole::Nap => "nap",
        PeerRole::Gn => "gn",
        other => return Err(format!("{other:?} is not a PAN role")),
    };
    if outcome.text("pan_role") != Some(expected_role) {
        return Err(format!(
            "the peer reported role {:?}, expected {expected_role}",
            outcome.text("pan_role")
        ));
    }
    if !outcome.bool("pan_connected")? {
        return Err(format!(
            "the peer never opened its BNEP channel: {:?}",
            outcome.text("error")
        ));
    }
    if !outcome.bool("pan_closed")? {
        return Err("the peer did not observe the channel teardown".into());
    }
    let expected = PAN_FRAMES;
    let sent = outcome.u32("pan_frames_sent")?;
    if sent != expected {
        return Err(format!("the peer sent {sent} frames instead of {expected}"));
    }
    let received = outcome.u32("pan_frames_received")?;
    if received != expected {
        return Err(format!(
            "the peer received {received} frames instead of {expected}"
        ));
    }
    let bytes = outcome.u32("pan_bytes_received")?;
    if bytes != expected_peer_bytes() {
        return Err(format!(
            "the peer received {bytes} payload bytes instead of {}",
            expected_peer_bytes()
        ));
    }
    if !outcome.bool("pan_net_filter_sent")? || !outcome.bool("pan_multicast_filter_sent")? {
        return Err("the peer did not send both filter requests".into());
    }
    if !outcome.bool("pan_valid")? {
        return Err(format!(
            "the peer rejected the exchange: {:?}",
            outcome.text("error")
        ));
    }
    Ok(())
}

/// Our PANU discovers and connects to a BTstack NAP or GN, and both sides
/// exchange frames, filters, and teardown.
pub fn panu_connects_to_a_btstack_gateway(peer_role: PeerRole) -> Result<(), String> {
    if !matches!(peer_role, PeerRole::Nap | PeerRole::Gn) {
        return Err(format!("{peer_role:?} is not a PAN gateway role"));
    }
    run_session(PanRole::Panu, peer_role, None)
}

/// Our NAP or GN accepts a BTstack PANU and runs the same exchange.
pub fn gateway_accepts_a_btstack_panu(our_role: PanRole) -> Result<(), String> {
    let destination = match our_role {
        PanRole::Nap => PeerRole::Nap,
        PanRole::Gn => PeerRole::Gn,
        PanRole::Panu => return Err("the acceptor must be a NAP or GN".into()),
    };
    run_session(our_role, PeerRole::Panu, Some(destination))
}
