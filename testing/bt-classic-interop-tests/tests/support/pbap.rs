//! Shared harness for the live PBAP interoperability tests.
//!
//! Zephyr implements both PBAP roles, and BTstack provides a Phonebook Access
//! Client. The suite therefore runs both live directions:
//!
//! - a peer PCE discovers our [`PbapServer`] record over SDP, opens the OBEX
//!   channel in ERTM, queries the phonebook size, pulls the phonebook,
//!   navigates to a folder, pulls a vCard listing and one vCard, and
//!   disconnects;
//! - our [`PbapClient`] discovers a Zephyr PSE record and runs the same
//!   sequence against it.
//!
//! Zephyr's GOEP transport requires an encrypted link, so its PBAP suites use
//! the encrypted entry points below. BTstack's PCE runs on an unencrypted link.
#![allow(dead_code)]

use std::os::unix::net::UnixStream;
use std::thread;
use std::time::{Duration as StdDuration, Instant as StdInstant};

use bt_classic_core::{
    DEFAULT_MTU, DefaultHost, ErtmParams, Event as CoreEvent, HostConfig, L2capChannelParams, Psm,
    PsmPolicy, ScanEnable, SdpConfig, SecurityRequirements, SegmentedParams, Service,
    ServiceRecord, sdp_services,
};
use bt_classic_obex::{
    DualBearer, ObexAction, ObexBearer, ObexConfig, ObexOperation, ObexRfcommTransport,
    ResponseCode, RfcommObexAction, sdp::BearerPreference,
};
use bt_classic_pbap::{
    ApplicationParameters, ClientEvent, DefaultPbapClient, DefaultPbapRfcommServer,
    DefaultPbapServer, ObjectType, PbapBearerServer, PbapConfig, PbapRequest, SETPATH_DONT_CREATE,
    ServerEvent, pbap_pse_record,
    sdp::{DEFAULT_FEATURES, PSE_SERVICE},
};
use bt_classic_rfcomm::{PSM as RFCOMM_PSM, RfcommConfig, RfcommSession, ServerChannel};
use bt_classic_tests::support::{l2cap as shared_l2cap, rfcomm as shared_rfcomm};
use bt_core::{Duration as CoreDuration, Instant, Status};

use super::interop::{
    Clock, HciLink, PEER_ADDR, Peer, PeerOptions, PeerOutcome, PeerRole, PeerScenario, PeerTuning,
    connect_encrypted, wait_initialized,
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
const OPERATION_TIMEOUT: StdDuration = StdDuration::from_secs(25);
const FINISH_TIMEOUT: StdDuration = StdDuration::from_secs(40);
const PEER_DURATION: StdDuration = StdDuration::from_secs(60);

const RFCOMM_PBAP_CHANNEL: u8 = 6;

static RFCOMM_PSE_RECORD: &[ServiceRecord] = &[pbap_pse_record! {
    bearer: rfcomm(RFCOMM_PBAP_CHANNEL),
    features: DEFAULT_FEATURES,
}];
static RFCOMM_PSE_SERVICE: Service = Service::new(&RFCOMM_PSE_RECORD[0]);

type Rfcomm = RfcommSession<8, 1024, 1024, 16>;

/// The OBEX bearer a harness drives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TestBearer {
    L2cap,
    Rfcomm,
}

impl TestBearer {
    const fn is_rfcomm(self) -> bool {
        matches!(self, Self::Rfcomm)
    }
}

fn rfcomm_channel(raw: u8) -> ServerChannel {
    ServerChannel::new(raw).unwrap()
}

fn rfcomm_config() -> RfcommConfig {
    RfcommConfig {
        l2cap_params: L2capChannelParams::basic(672),
        // Zephyr's GOEP RFCOMM transport rejects a DLC whose negotiated MTU is
        // below BT_OBEX_MIN_MTU (255). N1 + 5 must also fit the 672-byte L2CAP
        // MTU, so 667 is the largest usable frame size here.
        max_frame_size: 667,
        initial_credits: 7,
        response_timeout: CoreDuration::from_secs(5),
        max_retries: 3,
        auto_accept: false,
    }
}

fn pbap_server_config(bearer: TestBearer) -> PbapConfig {
    PbapConfig {
        obex: ObexConfig::default(),
        security: Some(SecurityRequirements::NONE),
        l2cap_params: L2capChannelParams::enhanced_retransmission(
            DEFAULT_MTU,
            SegmentedParams::new(),
            ErtmParams::new(),
        ),
        rfcomm_server_channel: rfcomm_channel(RFCOMM_PBAP_CHANNEL),
        preference: if bearer.is_rfcomm() {
            BearerPreference::RfcommOnly
        } else {
            BearerPreference::PreferL2cap
        },
        ..PbapConfig::DEFAULT
    }
}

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

/// A spawned peer PBAP client together with our PSE facade and HCI link.
pub struct PbapHarness<B: ObexBearer> {
    peer: Peer,
    link: HciLink,
    clock: Clock,
    server: PbapBearerServer<B>,
    rfcomm: Rfcomm,
    bearer: TestBearer,
    events: Vec<ServerApp>,
}

impl PbapHarness<DualBearer<512, 512, 8, 8, 4>> {
    /// Spawns a BTstack PBAP client and starts our PSE over L2CAP.
    pub fn start() -> Result<Self, String> {
        Self::start_common(
            TestBearer::L2cap,
            false,
            DefaultPbapServer::new(pbap_server_config(TestBearer::L2cap))
                .map_err(|error| format!("create the PBAP server: {error:?}"))?,
        )
    }

    /// Starts our PSE against a peer client that requires an encrypted link.
    pub fn start_encrypted() -> Result<Self, String> {
        Self::start_common(
            TestBearer::L2cap,
            true,
            DefaultPbapServer::new(pbap_server_config(TestBearer::L2cap))
                .map_err(|error| format!("create the PBAP server: {error:?}"))?,
        )
    }
}

impl PbapHarness<ObexRfcommTransport<512, 512, 8, 8, 4>> {
    /// Starts our RFCOMM-only PSE against an encrypted Zephyr client.
    pub fn start_rfcomm_encrypted() -> Result<Self, String> {
        Self::start_common(
            TestBearer::Rfcomm,
            true,
            DefaultPbapRfcommServer::new(pbap_server_config(TestBearer::Rfcomm))
                .map_err(|error| format!("create the PBAP server: {error:?}"))?,
        )
    }
}

impl<B: ObexBearer> PbapHarness<B> {
    fn start_common(
        bearer: TestBearer,
        encrypted: bool,
        mut server: PbapBearerServer<B>,
    ) -> Result<Self, String> {
        let clock = Clock::new();
        let options = PeerOptions {
            role: PeerRole::PbapClient,
            scenario: PeerScenario::PbapSession,
            packets: 1,
            duration: PEER_DURATION,
            wideband: false,
            acl_mtu: None,
            tuning: if bearer.is_rfcomm() {
                PeerTuning::default().rfcomm_transport()
            } else {
                PeerTuning::default()
            },
        };
        let mut peer = if encrypted {
            Peer::spawn_encrypted(options)
        } else {
            Peer::spawn(options)
        }
        .map_err(|error| format!("spawn peer: {error}"))?;
        peer.wait_ready(StdDuration::from_secs(20))?;

        let stream = UnixStream::connect(peer.socket_path())
            .map_err(|error| format!("connect to peer HCI socket: {error}"))?;
        let mut link = HciLink::new(stream, DefaultHost::new(host_config(bearer)))
            .map_err(|error| format!("wrap HCI socket: {error}"))?;
        if encrypted {
            link.answer_security(true);
        }
        link.stack.init(clock.now());
        wait_initialized(&mut link, &clock, StdDuration::from_secs(10))?;
        if bearer.is_rfcomm() {
            link.stack
                .register_psm(Psm::new(RFCOMM_PSM).unwrap(), PsmPolicy::manual(672))
                .map_err(|error| format!("register the RFCOMM PSM: {error:?}"))?;
        }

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
            rfcomm: Rfcomm::new(rfcomm_config())
                .map_err(|error| format!("create the RFCOMM session: {error:?}"))?,
            bearer,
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
            rfcomm,
            bearer,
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
            if bearer.is_rfcomm() {
                rfcomm.handle_core_event(now, &event).map_err(|error| {
                    format!("the RFCOMM session rejected a core event: {error:?}")
                })?;
            }
            Ok(())
        })?;
        if let Some(error) = failure {
            return Err(error);
        }

        link.pending
            .retry(&mut link.stack, now)
            .map_err(|error| format!("cannot retry L2CAP: {error:?}"))?;
        apply_actions(link, server, rfcomm, *bearer, now)?;
        server.handle_timeout(now);
        link.pending
            .retry(&mut link.stack, now)
            .map_err(|error| format!("cannot retry L2CAP: {error:?}"))?;
        apply_actions(link, server, rfcomm, *bearer, now)?;
        if bearer.is_rfcomm() {
            pump_server_rfcomm(link, server, rfcomm, now)?;
        }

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

fn host_config(bearer: TestBearer) -> HostConfig {
    let services = if bearer.is_rfcomm() {
        sdp_services![RFCOMM_PSE_SERVICE]
    } else {
        sdp_services![PSE_SERVICE]
    };
    HostConfig {
        scan_enable: ScanEnable::Page,
        auto_accept_connections: true,
        sdp: SdpConfig {
            services,
            ..SdpConfig::default()
        },
        ..HostConfig::default()
    }
}

fn apply_actions<B: ObexBearer>(
    link: &mut HciLink,
    server: &mut PbapBearerServer<B>,
    rfcomm: &mut Rfcomm,
    bearer: TestBearer,
    now: Instant,
) -> Result<(), String> {
    while let Some(action) = server.poll_action() {
        match action {
            ObexAction::L2cap(action) => {
                shared_l2cap::apply_action(&mut link.stack, now, action, &mut link.pending)?;
            }
            ObexAction::Rfcomm(RfcommObexAction::Send { dlci, data }) => {
                if !bearer.is_rfcomm() {
                    return Err("unexpected RFCOMM action on the L2CAP interop link".into());
                }
                let result = rfcomm.send(dlci, data);
                let blocked = result == Err(bt_classic_rfcomm::Error::WouldBlock);
                server.send_complete(result);
                if blocked {
                    break;
                }
            }
            ObexAction::Rfcomm(action) => {
                if !bearer.is_rfcomm() {
                    if matches!(action, RfcommObexAction::Listen { .. }) {
                        continue;
                    }
                    return Err("unexpected RFCOMM action on the L2CAP interop link".into());
                }
                action
                    .apply(rfcomm, now)
                    .map_err(|error| format!("cannot apply an RFCOMM action: {error:?}"))?;
            }
        }
    }
    Ok(())
}

fn pump_server_rfcomm<B: ObexBearer>(
    link: &mut HciLink,
    server: &mut PbapBearerServer<B>,
    rfcomm: &mut Rfcomm,
    now: Instant,
) -> Result<(), String> {
    for _ in 0..128 {
        let mut progress = false;
        while let Some(action) = rfcomm.poll_action() {
            shared_rfcomm::apply_action(&mut link.stack, now, action, &mut link.pending)
                .map_err(|error| format!("cannot apply an RFCOMM action: {error}"))?;
            progress = true;
        }
        link.pending
            .retry(&mut link.stack, now)
            .map_err(|error| format!("cannot retry L2CAP: {error:?}"))?;
        while let Some(event) = rfcomm.poll_event() {
            server
                .handle_rfcomm_event(now, &event)
                .map_err(|error| format!("the PBAP server rejected an RFCOMM event: {error:?}"))?;
            progress = true;
        }
        apply_actions(link, server, rfcomm, TestBearer::Rfcomm, now)?;
        if !progress {
            break;
        }
    }
    Ok(())
}

fn answer_request<B: ObexBearer>(
    server: &mut PbapBearerServer<B>,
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
    server_session(PbapHarness::start()?)
}

/// Runs a peer client that requires an encrypted link against our PSE.
pub fn server_serves_a_peer_client_encrypted() -> Result<(), String> {
    server_session(PbapHarness::start_encrypted()?)
}

/// Runs an encrypted Zephyr client against our RFCOMM-only PSE.
pub fn server_serves_a_peer_client_rfcomm() -> Result<(), String> {
    server_session(PbapHarness::start_rfcomm_encrypted()?)
}

fn server_session<B: ObexBearer>(mut harness: PbapHarness<B>) -> Result<(), String> {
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

// ---------------------------------------------------------------------------
// Our PCE against a peer PSE
// ---------------------------------------------------------------------------

fn client_host_config() -> HostConfig {
    HostConfig {
        scan_enable: ScanEnable::Page,
        auto_accept_connections: true,
        ..HostConfig::default()
    }
}

fn client_config(bearer: TestBearer) -> PbapConfig {
    PbapConfig {
        obex: ObexConfig {
            srm: true,
            ..ObexConfig::default()
        },
        security: Some(SecurityRequirements::NONE),
        l2cap_params: L2capChannelParams::enhanced_retransmission(
            DEFAULT_MTU,
            SegmentedParams::new(),
            ErtmParams::new(),
        ),
        preference: if bearer.is_rfcomm() {
            BearerPreference::RfcommOnly
        } else {
            BearerPreference::PreferL2cap
        },
        ..PbapConfig::DEFAULT
    }
}

fn apply_client_actions(
    link: &mut HciLink,
    client: &mut DefaultPbapClient,
    rfcomm: &mut Rfcomm,
    bearer: TestBearer,
    now: Instant,
) -> Result<(), String> {
    while let Some(action) = client.poll_action() {
        match action {
            ObexAction::L2cap(action) => {
                shared_l2cap::apply_action(&mut link.stack, now, action, &mut link.pending)?;
            }
            ObexAction::Rfcomm(RfcommObexAction::Send { dlci, data }) => {
                if !bearer.is_rfcomm() {
                    return Err("unexpected RFCOMM action on the L2CAP interop link".into());
                }
                let result = rfcomm.send(dlci, data);
                let blocked = result == Err(bt_classic_rfcomm::Error::WouldBlock);
                client.send_complete(result);
                if blocked {
                    break;
                }
            }
            ObexAction::Rfcomm(action) => {
                if !bearer.is_rfcomm() {
                    if matches!(action, RfcommObexAction::Listen { .. }) {
                        continue;
                    }
                    return Err("unexpected RFCOMM action on the L2CAP interop link".into());
                }
                action
                    .apply(rfcomm, now)
                    .map_err(|error| format!("cannot apply an RFCOMM action: {error:?}"))?;
            }
        }
    }
    Ok(())
}

/// A spawned Zephyr PSE and our PBAP client.
pub struct PbapClientHarness {
    peer: Peer,
    link: HciLink,
    clock: Clock,
    client: DefaultPbapClient,
    rfcomm: Rfcomm,
    bearer: TestBearer,
    events: Vec<ClientApp>,
    phonebook: Vec<u8>,
    listing: Vec<u8>,
    vcard: Vec<u8>,
    size: Option<u16>,
    last_complete: Option<(Option<ObjectType>, ResponseCode)>,
    connected: bool,
    disconnected: bool,
}

/// An owned PBAP client event for diagnostics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClientApp {
    Connected(u32),
    Response(Option<ObjectType>, ResponseCode),
    Data(ObjectType, Vec<u8>, bool),
    Complete(Option<ObjectType>, ResponseCode),
    Disconnected(Status),
    SecurityRequired,
    Error(bt_classic_pbap::Error),
}

impl PbapClientHarness {
    /// Spawns Zephyr's PSE and connects our client over L2CAP.
    pub fn start() -> Result<Self, String> {
        Self::start_with(TestBearer::L2cap)
    }

    /// Spawns Zephyr's PSE and connects our client over RFCOMM.
    pub fn start_rfcomm() -> Result<Self, String> {
        Self::start_with(TestBearer::Rfcomm)
    }

    fn start_with(bearer: TestBearer) -> Result<Self, String> {
        let clock = Clock::new();
        let mut peer = Peer::spawn_encrypted(PeerOptions {
            role: PeerRole::PbapServer,
            scenario: PeerScenario::PbapSession,
            packets: 1,
            duration: PEER_DURATION,
            wideband: false,
            acl_mtu: None,
            tuning: if bearer.is_rfcomm() {
                PeerTuning::default().rfcomm_transport()
            } else {
                PeerTuning::default()
            },
        })
        .map_err(|error| format!("spawn peer: {error}"))?;
        peer.wait_ready(StdDuration::from_secs(20))?;

        let stream = UnixStream::connect(peer.socket_path())
            .map_err(|error| format!("connect to peer HCI socket: {error}"))?;
        let mut link = HciLink::new(stream, DefaultHost::new(client_host_config()))
            .map_err(|error| format!("wrap HCI socket: {error}"))?;
        link.answer_security(true);
        link.stack.init(clock.now());
        wait_initialized(&mut link, &clock, StdDuration::from_secs(10))?;
        if bearer.is_rfcomm() {
            link.stack
                .register_psm(Psm::new(RFCOMM_PSM).unwrap(), PsmPolicy::manual(672))
                .map_err(|error| format!("register the RFCOMM PSM: {error:?}"))?;
        }

        let client = DefaultPbapClient::new(client_config(bearer))
            .map_err(|error| format!("create the PBAP client: {error:?}"))?;
        let mut harness = Self {
            peer,
            link,
            clock,
            client,
            rfcomm: Rfcomm::new(rfcomm_config())
                .map_err(|error| format!("create the RFCOMM session: {error:?}"))?,
            bearer,
            events: Vec::new(),
            phonebook: Vec::new(),
            listing: Vec::new(),
            vcard: Vec::new(),
            size: None,
            last_complete: None,
            connected: false,
            disconnected: false,
        };
        if !bearer.is_rfcomm() {
            harness
                .client
                .register_psms(&mut harness.link.stack, bt_classic_core::OwnerId::UNOWNED)
                .map_err(|error| format!("register the OBEX PSM: {error:?}"))?;
        }
        harness
            .peer
            .signal_rust_ready()
            .map_err(|error| format!("signal rust ready: {error}"))?;

        let handle = connect_encrypted(
            &mut harness.link,
            &harness.clock,
            PEER_ADDR,
            StdDuration::from_secs(25),
        )?;
        harness
            .client
            .connect(harness.clock.now(), handle)
            .map_err(|error| format!("cannot start PBAP discovery: {error:?}"))?;
        harness.wait_until(CONNECT_TIMEOUT, |harness| harness.connected)?;
        Ok(harness)
    }

    /// The current time used by the profile.
    pub fn now(&self) -> Instant {
        self.clock.now()
    }

    /// Returns the events observed so far.
    pub fn events(&self) -> &[ClientApp] {
        &self.events
    }

    /// Runs the size, phonebook, folder, listing, and vCard sequence.
    pub fn exercise(&mut self) -> Result<(), String> {
        self.last_complete = None;
        self.client
            .get_phonebook_size(self.now(), b"telecom/pb.vcf")
            .map_err(|error| format!("cannot request the phonebook size: {error:?}"))?;
        let code = self.wait_for_complete(Some(ObjectType::Phonebook))?;
        if !code.is_success() {
            return Err(format!("the phonebook-size request failed: {code:?}"));
        }
        if self.size != Some(PHONEBOOK_SIZE) {
            return Err(format!(
                "unexpected phonebook size {:?}; events: {:?}",
                self.size, self.events
            ));
        }

        self.phonebook.clear();
        self.last_complete = None;
        self.client
            .pull_phonebook(self.now(), b"telecom/pb.vcf", &ApplicationParameters::new())
            .map_err(|error| format!("cannot pull the phonebook: {error:?}"))?;
        let code = self.wait_for_complete(Some(ObjectType::Phonebook))?;
        if !code.is_success() {
            return Err(format!("the phonebook pull failed: {code:?}"));
        }
        if !contains(&self.phonebook, b"BEGIN:VCARD")
            || !contains(&self.phonebook, b"FN:Alice")
            || !contains(&self.phonebook, b"FN:Bob")
        {
            return Err(format!(
                "the pulled phonebook was malformed: {:?}",
                String::from_utf8_lossy(&self.phonebook)
            ));
        }

        self.set_path(None)?;
        self.set_path(Some(b"telecom"))?;

        self.listing.clear();
        self.last_complete = None;
        self.client
            .pull_vcard_listing(self.now(), Some(b"pb"), &ApplicationParameters::new())
            .map_err(|error| format!("cannot pull the vCard listing: {error:?}"))?;
        let code = self.wait_for_complete(Some(ObjectType::VCardListing))?;
        if !code.is_success() {
            return Err(format!("the vCard listing pull failed: {code:?}"));
        }
        if !contains(&self.listing, b"1.vcf")
            || !contains(&self.listing, b"2.vcf")
            || !contains(&self.listing, b"Alice")
            || !contains(&self.listing, b"Bob")
        {
            return Err(format!(
                "the pulled listing was malformed: {:?}",
                String::from_utf8_lossy(&self.listing)
            ));
        }

        self.set_path(None)?;
        self.set_path(Some(b"telecom"))?;
        self.set_path(Some(b"pb"))?;

        self.vcard.clear();
        self.last_complete = None;
        self.client
            .pull_vcard(self.now(), b"1.vcf", &ApplicationParameters::new())
            .map_err(|error| format!("cannot pull the vCard: {error:?}"))?;
        let code = self.wait_for_complete(Some(ObjectType::VCard))?;
        if !code.is_success() {
            return Err(format!("the vCard pull failed: {code:?}"));
        }
        if !contains(&self.vcard, b"BEGIN:VCARD") || !contains(&self.vcard, b"FN:Alice") {
            return Err(format!(
                "the pulled vCard was malformed: {:?}",
                String::from_utf8_lossy(&self.vcard)
            ));
        }

        self.client
            .disconnect(self.now())
            .map_err(|error| format!("cannot disconnect PBAP: {error:?}"))?;
        self.wait_until(OPERATION_TIMEOUT, |harness| harness.disconnected)?;
        Ok(())
    }

    /// Waits for the peer to exit while still servicing the link.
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

    fn set_path(&mut self, name: Option<&[u8]>) -> Result<(), String> {
        self.last_complete = None;
        self.client
            .set_path(self.now(), SETPATH_DONT_CREATE, name)
            .map_err(|error| {
                format!(
                    "cannot set the PBAP path {:?}: {error:?}",
                    name.map(String::from_utf8_lossy)
                )
            })?;
        let code = self.wait_for_complete(None)?;
        if !code.is_success() {
            return Err(format!("the SETPATH failed: {code:?}"));
        }
        Ok(())
    }

    fn wait_for_complete(&mut self, object: Option<ObjectType>) -> Result<ResponseCode, String> {
        let deadline = StdInstant::now() + OPERATION_TIMEOUT;
        loop {
            self.pump()?;
            if let Some((seen, code)) = self.last_complete
                && seen == object
            {
                return Ok(code);
            }
            if self.link.is_closed() {
                return Err(format!(
                    "the peer closed the transport; peer log:\n{}",
                    self.peer.log_tail()
                ));
            }
            if StdInstant::now() >= deadline {
                return Err(format!(
                    "timed out waiting for {:?}; last events: {:?}; peer log:\n{}",
                    object,
                    self.events,
                    self.peer.log_tail()
                ));
            }
            thread::sleep(StdDuration::from_millis(1));
        }
    }

    /// Services the link for one iteration.
    pub fn pump(&mut self) -> Result<(), String> {
        let now = self.clock.now();
        let Self {
            link,
            client,
            rfcomm,
            bearer,
            events,
            phonebook,
            listing,
            vcard,
            size,
            last_complete,
            connected,
            disconnected,
            ..
        } = self;

        let mut failure = None;
        link.service(now, |now, event| {
            match event {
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
            client
                .handle_core_event(now, &event)
                .map_err(|error| format!("the PBAP client rejected a core event: {error:?}"))?;
            if bearer.is_rfcomm() {
                rfcomm.handle_core_event(now, &event).map_err(|error| {
                    format!("the RFCOMM session rejected a core event: {error:?}")
                })?;
            }
            Ok(())
        })?;
        if let Some(error) = failure {
            return Err(error);
        }

        link.pending
            .retry(&mut link.stack, now)
            .map_err(|error| format!("cannot retry L2CAP: {error:?}"))?;
        apply_client_actions(link, client, rfcomm, *bearer, now)?;
        client.handle_timeout(now);
        link.pending
            .retry(&mut link.stack, now)
            .map_err(|error| format!("cannot retry L2CAP: {error:?}"))?;
        apply_client_actions(link, client, rfcomm, *bearer, now)?;
        if bearer.is_rfcomm() {
            pump_client_rfcomm(link, client, rfcomm, now)?;
        }

        let mut profile_error = None;
        while let Some(event) = client.poll_event() {
            let record = match event {
                ClientEvent::Connected { connection_id, .. } => {
                    *connected = true;
                    ClientApp::Connected(connection_id)
                }
                ClientEvent::Response {
                    object,
                    code,
                    parameters,
                    ..
                } => {
                    if object == Some(ObjectType::Phonebook)
                        && let Some(parameters) = parameters
                    {
                        *size = parameters.phonebook_size;
                    }
                    ClientApp::Response(object, code)
                }
                ClientEvent::Data {
                    object, data, end, ..
                } => {
                    match object {
                        ObjectType::Phonebook => phonebook.extend_from_slice(data),
                        ObjectType::VCardListing => listing.extend_from_slice(data),
                        ObjectType::VCard => vcard.extend_from_slice(data),
                    }
                    ClientApp::Data(object, data.to_vec(), end)
                }
                ClientEvent::Complete {
                    object, response, ..
                } => {
                    *last_complete = Some((object, response));
                    ClientApp::Complete(object, response)
                }
                ClientEvent::Disconnected { reason, .. } => {
                    *disconnected = true;
                    ClientApp::Disconnected(reason)
                }
                ClientEvent::SecurityRequired { .. } => ClientApp::SecurityRequired,
                ClientEvent::Error(error) => {
                    profile_error = Some(error);
                    ClientApp::Error(error)
                }
            };
            events.push(record);
        }

        if let Some(error) = profile_error {
            return Err(format!("the PBAP client reported an error: {error:?}"));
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
                    "timed out after {timeout:?}; last events: {:?}; peer log:\n{}",
                    self.events,
                    self.peer.log_tail()
                ));
            }
            thread::sleep(StdDuration::from_millis(1));
        }
    }
}

/// Drives an RFCOMM session to quiescence for a client facade.
fn pump_client_rfcomm(
    link: &mut HciLink,
    client: &mut DefaultPbapClient,
    rfcomm: &mut Rfcomm,
    now: Instant,
) -> Result<(), String> {
    for _ in 0..128 {
        let mut progress = false;
        while let Some(action) = rfcomm.poll_action() {
            shared_rfcomm::apply_action(&mut link.stack, now, action, &mut link.pending)
                .map_err(|error| format!("cannot apply an RFCOMM action: {error}"))?;
            progress = true;
        }
        link.pending
            .retry(&mut link.stack, now)
            .map_err(|error| format!("cannot retry L2CAP: {error:?}"))?;
        while let Some(event) = rfcomm.poll_event() {
            client
                .handle_rfcomm_event(now, &event)
                .map_err(|error| format!("the PBAP client rejected an RFCOMM event: {error:?}"))?;
            progress = true;
        }
        apply_client_actions(link, client, rfcomm, TestBearer::Rfcomm, now)?;
        if !progress {
            break;
        }
    }
    Ok(())
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

fn assert_pse(outcome: &PeerOutcome) -> Result<(), String> {
    outcome.require_success()?;
    for field in [
        "pbap_connected",
        "pbap_phonebook",
        "pbap_listing",
        "pbap_vcard",
        "pbap_disconnect",
        "pbap_valid",
    ] {
        if !outcome.bool(field)? {
            return Err(format!(
                "the peer did not observe {field}; result: {:?}; peer log:\n{}",
                outcome.fields, outcome.log_tail
            ));
        }
    }
    Ok(())
}

/// Runs our PBAP client against Zephyr's PSE.
pub fn client_pulls_from_a_peer_server() -> Result<(), String> {
    client_session(PbapClientHarness::start()?)
}

/// Runs our PBAP client against Zephyr's PSE over RFCOMM.
pub fn client_pulls_from_a_peer_server_rfcomm() -> Result<(), String> {
    client_session(PbapClientHarness::start_rfcomm()?)
}

fn client_session(mut harness: PbapClientHarness) -> Result<(), String> {
    harness.exercise()?;
    let outcome = harness.finish()?;
    assert_pse(&outcome)?;
    if !harness.events().iter().any(|event| {
        matches!(
            event,
            ClientApp::Complete(Some(ObjectType::VCard), code) if code.is_success()
        )
    }) {
        return Err("our client did not complete the vCard pull".into());
    }
    Ok(())
}
