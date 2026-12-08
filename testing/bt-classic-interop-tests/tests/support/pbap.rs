//! Shared harness for the live PBAP interoperability tests.
//!
//! BTstack provides a Phonebook Access Client (PCE) but no PSE, so the live
//! direction is BTstack's client against our [`PbapServer`]. The peer discovers
//! our PSE record over SDP, opens the OBEX channel in ERTM, queries the
//! phonebook size, pulls the phonebook, navigates to a folder, pulls a vCard
//! listing, pulls one vCard, and disconnects.
//!
//! Bumble and Zephyr do not implement PBAP. The reverse direction (our PCE
//! against a peer PSE) is covered by the two-stack simulated suite until a
//! pinned peer grows a PBAP server.
#![allow(dead_code)]

use std::os::unix::net::UnixStream;
use std::thread;
use std::time::{Duration as StdDuration, Instant as StdInstant};

use bt_classic_core::{
    DEFAULT_MTU, DefaultHost, ErtmParams, Event as CoreEvent, HostConfig, Instant,
    L2capChannelParams, ScanEnable, SdpConfig, SecurityRequirements, Status, sdp_services,
};
use bt_classic_obex::{ObexAction, ObexConfig, ObexOperation, ResponseCode, RfcommObexAction};
use bt_classic_pbap::{
    ApplicationParameters, DefaultPbapServer, ObjectType, PbapConfig, PbapRequest, ServerEvent,
    sdp::PSE_SERVICE,
};
use bt_classic_tests::support::l2cap as shared_l2cap;

use super::interop::{
    Clock, HciLink, Peer, PeerOptions, PeerOutcome, PeerRole, PeerScenario, PeerTuning,
    wait_initialized,
};

/// The phonebook size our PSE reports.
pub const PHONEBOOK_SIZE: u16 = 2;

/// The aggregate phonebook body served by our PSE.
pub const PHONEBOOK: &[u8] =
    b"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Alice\r\nTEL:12345\r\nEND:VCARD\r\n\
BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Bob\r\nTEL:67890\r\nEND:VCARD\r\n";

/// The vCard listing body served by our PSE.
///
/// BTstack advertises a small OBEX maximum packet length over the L2CAP ERTM
/// bearer, so the interop fixture stays within one response. A real PSE
/// streams larger listings as `Continue` responses.
pub const LISTING: &[u8] = b"<vCard-listing version=\"1.0\">\
<card handle=\"1.vcf\" name=\"Alice\"/>\
<card handle=\"2.vcf\" name=\"Bob\"/>\
</vCard-listing>";

/// The single vCard body served by our PSE.
pub const VCARD: &[u8] = b"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Alice\r\nTEL:12345\r\nEND:VCARD\r\n";

const CONNECT_TIMEOUT: StdDuration = StdDuration::from_secs(25);
const FINISH_TIMEOUT: StdDuration = StdDuration::from_secs(40);
const PEER_DURATION: StdDuration = StdDuration::from_secs(60);

/// An owned PBAP server event so assertions can outlive the borrowed payload.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerApp {
    Connected,
    Request(PbapRequest),
    Complete(ResponseCode),
    Disconnected(Status),
    SecurityRequired,
    Error(bt_classic_pbap::Error),
}

/// A spawned BTstack PBAP client together with our PSE facade and HCI link.
pub struct PbapHarness {
    peer: Peer,
    link: HciLink,
    clock: Clock,
    server: DefaultPbapServer,
    events: Vec<ServerApp>,
}

impl PbapHarness {
    /// Spawns a BTstack PBAP client and starts our PSE.
    pub fn start() -> Result<Self, String> {
        let clock = Clock::new();
        let mut peer = Peer::spawn(PeerOptions {
            role: PeerRole::PbapClient,
            scenario: PeerScenario::PbapSession,
            packets: 1,
            duration: PEER_DURATION,
            wideband: false,
            acl_mtu: None,
            tuning: PeerTuning::default(),
        })
        .map_err(|error| format!("spawn peer: {error}"))?;
        peer.wait_ready(StdDuration::from_secs(20))?;

        let stream = UnixStream::connect(peer.socket_path())
            .map_err(|error| format!("connect to peer HCI socket: {error}"))?;
        let mut link = HciLink::new(stream, DefaultHost::new(host_config()))
            .map_err(|error| format!("wrap HCI socket: {error}"))?;
        link.stack.init(clock.now());
        wait_initialized(&mut link, &clock, StdDuration::from_secs(10))?;

        // BTstack's PBAP client opens OBEX over L2CAP in ERTM. Prefer ERTM on
        // the inbound PSE channel; the policy still accepts a Basic-mode peer.
        let mut server = DefaultPbapServer::new(PbapConfig {
            obex: ObexConfig::default(),
            security: Some(SecurityRequirements::NONE),
            l2cap_params: L2capChannelParams::enhanced_retransmission(
                DEFAULT_MTU,
                ErtmParams::new(),
            ),
            ..PbapConfig::DEFAULT
        })
        .map_err(|error| format!("create the PBAP server: {error:?}"))?;
        server
            .register_psms(&mut link.stack, bt_classic_core::OwnerId::UNOWNED)
            .map_err(|error| format!("cannot register the OBEX PSM: {error:?}"))?;
        server
            .listen(clock.now())
            .map_err(|error| format!("cannot listen for PBAP: {error:?}"))?;

        peer.signal_rust_ready()
            .map_err(|error| format!("signal rust ready: {error}"))?;

        Ok(Self {
            peer,
            link,
            clock,
            server,
            events: Vec::new(),
        })
    }

    /// The current time used by the profile.
    pub fn now(&self) -> Instant {
        self.clock.now()
    }

    /// Returns every application event observed so far.
    pub fn events(&self) -> &[ServerApp] {
        &self.events
    }

    /// Returns whether the OBEX session is established.
    pub fn is_connected(&self) -> bool {
        self.server.is_connected()
    }

    /// Waits until the peer opens the OBEX session.
    pub fn wait_for_connected(&mut self) -> Result<(), String> {
        self.wait_until(CONNECT_TIMEOUT, |harness| harness.is_connected())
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
                    "the peer did not exit; peer log:\n{}",
                    self.peer.log_tail()
                ));
            }
            thread::sleep(StdDuration::from_millis(5));
        }
    }

    /// Services the link for one iteration.
    pub fn pump(&mut self) -> Result<(), String> {
        let now = self.clock.now();
        let Self {
            link,
            server,
            events,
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
            server
                .handle_core_event(now, &event)
                .map_err(|error| format!("the PBAP server rejected a core event: {error:?}"))?;
            Ok(())
        })?;
        if let Some(error) = failure {
            return Err(error);
        }

        link.pending
            .retry(&mut link.stack, now)
            .map_err(|error| format!("cannot retry L2CAP: {error:?}"))?;
        apply_actions(link, server, now)?;
        server.handle_timeout(now);
        link.pending
            .retry(&mut link.stack, now)
            .map_err(|error| format!("cannot retry L2CAP: {error:?}"))?;
        apply_actions(link, server, now)?;

        let mut pending = Vec::new();
        while let Some(event) = server.poll_event() {
            let record = match event {
                ServerEvent::Connected { .. } => ServerApp::Connected,
                ServerEvent::Request { request, .. } => ServerApp::Request(request),
                ServerEvent::Data { .. } => continue,
                ServerEvent::Complete { response, .. } => ServerApp::Complete(response),
                ServerEvent::Disconnected { reason, .. } => ServerApp::Disconnected(reason),
                ServerEvent::SecurityRequired { .. } => ServerApp::SecurityRequired,
                ServerEvent::Error(error) => ServerApp::Error(error),
            };
            pending.push(record);
        }

        for record in &pending {
            match record {
                ServerApp::Request(request) => answer_request(server, now, *request)?,
                ServerApp::Error(error) => {
                    return Err(format!("the PBAP server reported an error: {error:?}"));
                }
                _ => {}
            }
        }
        events.extend(pending);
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
                    "timed out after {timeout:?}; last events: {:?}; peer log:\n{}",
                    self.events,
                    self.peer.log_tail()
                ));
            }
            thread::sleep(StdDuration::from_millis(1));
        }
    }
}

fn host_config() -> HostConfig {
    HostConfig {
        scan_enable: ScanEnable::Page,
        auto_accept_connections: true,
        sdp: SdpConfig {
            services: sdp_services![PSE_SERVICE],
            ..SdpConfig::default()
        },
        ..HostConfig::default()
    }
}

fn apply_actions(
    link: &mut HciLink,
    server: &mut DefaultPbapServer,
    now: Instant,
) -> Result<(), String> {
    while let Some(action) = server.poll_action() {
        match action {
            ObexAction::L2cap(action) => {
                shared_l2cap::apply_action(&mut link.stack, now, action, &mut link.pending)?;
            }
            ObexAction::Rfcomm(RfcommObexAction::Listen { .. }) => {}
            ObexAction::Rfcomm(_) => {
                return Err("unexpected RFCOMM action on the L2CAP interop link".into());
            }
        }
    }
    Ok(())
}

fn answer_request(
    server: &mut DefaultPbapServer,
    now: Instant,
    request: PbapRequest,
) -> Result<(), String> {
    match request.operation {
        ObexOperation::Get { .. } => {}
        ObexOperation::SetPath { .. } | ObexOperation::Abort => {
            server
                .respond_error(now, ResponseCode::Success)
                .map_err(|error| format!("cannot answer SETPATH/ABORT: {error:?}"))?;
            return Ok(());
        }
        ObexOperation::Put { .. } => {
            server
                .respond_error(now, ResponseCode::MethodNotAllowed)
                .map_err(|error| format!("cannot reject PUT: {error:?}"))?;
            return Ok(());
        }
        _ => {
            server
                .respond_error(now, ResponseCode::NotImplemented)
                .map_err(|error| format!("cannot reject the request: {error:?}"))?;
            return Ok(());
        }
    }

    if request.is_size_request() {
        let object = request.object_type.unwrap_or(ObjectType::Phonebook);
        server
            .respond_size(now, object, PHONEBOOK_SIZE)
            .map_err(|error| format!("cannot answer the size query: {error:?}"))?;
        return Ok(());
    }

    match request.object_type {
        Some(ObjectType::Phonebook) => server
            .respond_phonebook(
                now,
                ResponseCode::Success,
                PHONEBOOK.len() as u32,
                PHONEBOOK,
                true,
            )
            .map_err(|error| format!("cannot answer the phonebook: {error:?}"))?,
        Some(ObjectType::VCardListing) => {
            let parameters = ApplicationParameters {
                phonebook_size: Some(PHONEBOOK_SIZE),
                ..ApplicationParameters::new()
            };
            server
                .respond_listing(
                    now,
                    ResponseCode::Success,
                    LISTING.len() as u32,
                    &parameters,
                    LISTING,
                    true,
                )
                .map_err(|error| format!("cannot answer the listing: {error:?}"))?;
        }
        Some(ObjectType::VCard) => server
            .respond_vcard(now, ResponseCode::Success, VCARD.len() as u32, VCARD, true)
            .map_err(|error| format!("cannot answer the vCard: {error:?}"))?,
        None => server
            .respond_error(now, ResponseCode::NotImplemented)
            .map_err(|error| format!("cannot reject an unknown object: {error:?}"))?,
    }
    Ok(())
}

fn assert_peer(outcome: &PeerOutcome) -> Result<(), String> {
    outcome.require_success()?;
    for field in [
        "pbap_connected",
        "pbap_phonebook_valid",
        "pbap_listing_valid",
        "pbap_vcard_valid",
        "pbap_valid",
    ] {
        if !outcome.bool(field)? {
            return Err(format!(
                "the peer did not observe {field}; result: {:?}; peer log:\n{}",
                outcome.fields, outcome.log_tail
            ));
        }
    }
    if outcome.u32("pbap_size")? != u32::from(PHONEBOOK_SIZE) {
        return Err(format!(
            "the peer reported an unexpected phonebook size; result: {:?}",
            outcome.fields
        ));
    }
    if outcome.u32("pbap_phonebook_bytes")? == 0 || outcome.u32("pbap_vcard_bytes")? == 0 {
        return Err(format!(
            "the peer received an empty PBAP object; result: {:?}",
            outcome.fields
        ));
    }
    if outcome.u32("pbap_listing_cards")? != 2 {
        return Err(format!(
            "the peer reported an unexpected listing count; result: {:?}",
            outcome.fields
        ));
    }
    Ok(())
}

fn request_count(events: &[ServerApp]) -> usize {
    events
        .iter()
        .filter(|event| matches!(event, ServerApp::Request(_)))
        .count()
}

/// Runs a BTstack Phonebook Access Client against our PSE.
pub fn server_serves_a_peer_client() -> Result<(), String> {
    let mut harness = PbapHarness::start()?;
    harness.wait_for_connected()?;

    let outcome = harness.finish()?;
    assert_peer(&outcome)?;

    let events = harness.events();
    if !events.contains(&ServerApp::Connected) {
        return Err("our PSE did not report a connected OBEX session".into());
    }
    let requests: Vec<&PbapRequest> = events
        .iter()
        .filter_map(|event| match event {
            ServerApp::Request(request) => Some(request),
            _ => None,
        })
        .collect();
    if requests.is_empty() {
        return Err("our PSE saw no PBAP requests".into());
    }
    let set_paths = requests
        .iter()
        .filter(|request| matches!(request.operation, ObexOperation::SetPath { .. }))
        .count();
    if set_paths != 5 {
        return Err(format!(
            "expected 5 SETPATH requests (root+telecom twice), saw {set_paths}; events: {events:?}"
        ));
    }
    if !requests.iter().any(|request| {
        request.object_type == Some(ObjectType::Phonebook) && request.is_size_request()
    }) {
        return Err("our PSE did not receive the phonebook-size request".into());
    }
    if !requests.iter().any(|request| {
        request.object_type == Some(ObjectType::Phonebook) && !request.is_size_request()
    }) {
        return Err("our PSE did not receive the phonebook pull".into());
    }
    if !requests.iter().any(|request| {
        request.object_type == Some(ObjectType::VCardListing)
            && request
                .name
                .as_ref()
                .is_some_and(|name| name.as_slice() == b"pb")
    }) {
        return Err("our PSE did not receive the vCard listing for `pb`".into());
    }
    if !requests.iter().any(|request| {
        request.object_type == Some(ObjectType::VCard)
            && request
                .name
                .as_ref()
                .is_some_and(|name| name.as_slice() == b"1.vcf")
    }) {
        return Err("our PSE did not receive the `1.vcf` vCard request".into());
    }
    if request_count(events) < 8 {
        return Err(format!("our PSE saw too few requests; events: {events:?}"));
    }
    Ok(())
}
