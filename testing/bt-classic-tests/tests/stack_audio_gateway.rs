//! Two-stack test for the combined HFP/HSP Audio Gateway.
//!
//! The gateway advertises one RFCOMM server channel per profile, so an HFP
//! hands-free unit and an HSP headset each reach their own engine through one
//! shared RFCOMM session.

mod support;

use bt_classic_core::{
    ConnHandle, Event, Instant, L2capAction, PendingActions, Role, SecurityRequirements,
    SecurityState, ServiceRecord, Status,
};
use bt_classic_hfp::{
    AudioGatewayAction, AudioGatewayEvent, AudioProfile, GatewayCore, GatewayRfcommSession,
    HfpAction, HfpConfig, HfpEvent, HfpFacade, HfpHandsFree, HspConfig, HspEvent, HspFacade,
    HspHeadset,
};
use bt_classic_rfcomm::{RfcommConfig, RfcommEvent};
use bt_classic_tests::support::{
    hfp as shared_hfp, hsp as shared_hsp, pcm as shared_pcm,
    pending::{PendingL2cap, PendingSco},
    record::{CoreRecord, drain_core},
};
use support::stack::{PEER_A, PEER_B, Pair};

const HFP_CHANNEL: u8 = 3;
const HSP_CHANNEL: u8 = 4;
/// The peers' own server channels, used when the Audio Gateway initiates.
const HF_CHANNEL: u8 = 7;
const HS_CHANNEL: u8 = 8;
const AG_FEATURES: u16 = 0x01eb;
const AG_VERSION: u16 = 0x0105;
const HF_FEATURES: u16 = 0x0077;

static HFP_RECORDS: [ServiceRecord; 1] = [bt_classic_hfp::hfp_audio_gateway_record!(
    HFP_CHANNEL,
    AG_FEATURES,
    AG_VERSION
)];
static HSP_RECORDS: [ServiceRecord; 1] = [bt_classic_hfp::hsp_audio_gateway_record!(HSP_CHANNEL)];
static AG_RECORDS: [ServiceRecord; 2] = [HFP_RECORDS[0], HSP_RECORDS[0]];
static HF_RECORDS: [ServiceRecord; 1] = [bt_classic_hfp::hfp_hands_free_record!(
    HF_CHANNEL,
    HF_FEATURES,
    AG_VERSION
)];
static HS_RECORDS: [ServiceRecord; 1] = [bt_classic_hfp::hsp_headset_record!(HS_CHANNEL)];

fn peer_database(profile: AudioProfile) -> &'static [ServiceRecord] {
    match profile {
        AudioProfile::Hfp => &HF_RECORDS,
        AudioProfile::Hsp => &HS_RECORDS,
    }
}

#[allow(clippy::large_enum_variant)]
enum Peer {
    Hfp(HfpHandsFree<'static>),
    Hsp(HspHeadset<'static>),
}

enum PeerAction<'a> {
    Hfp(bt_classic_hfp::HfpAction<'a>),
    Hsp(bt_classic_hfp::HspAction<'a>),
}

impl Peer {
    fn new(profile: AudioProfile) -> Self {
        match profile {
            AudioProfile::Hfp => Self::Hfp(
                HfpHandsFree::new(
                    HfpConfig {
                        server_channel: HF_CHANNEL,
                        ..HfpConfig::hands_free()
                    },
                    shared_pcm::pcm_i16(),
                )
                .unwrap(),
            ),
            AudioProfile::Hsp => Self::Hsp(
                HspHeadset::new(
                    HspConfig {
                        server_channel: HS_CHANNEL,
                        ..HspConfig::headset()
                    },
                    shared_pcm::pcm_u8(),
                )
                .unwrap(),
            ),
        }
    }

    fn connect(&mut self, now: Instant) {
        match self {
            Self::Hfp(peer) => peer.connect(now, PEER_B).unwrap(),
            Self::Hsp(peer) => peer.connect(now, PEER_B).unwrap(),
        }
    }

    fn listen(&mut self, now: Instant) {
        match self {
            Self::Hfp(peer) => peer.listen(now).unwrap(),
            Self::Hsp(peer) => peer.listen(now).unwrap(),
        }
    }

    fn handle_core_event(&mut self, now: Instant, record: &CoreRecord) {
        match self {
            Self::Hfp(peer) => {
                if let Some(input) = shared_hfp::input(record) {
                    peer.handle_core_event(now, &input).unwrap();
                }
            }
            Self::Hsp(peer) => {
                if let Some(input) = shared_hsp::input(record) {
                    peer.handle_core_event(now, &input).unwrap();
                }
            }
        }
    }

    fn poll_action(&mut self) -> Option<PeerAction<'_>> {
        match self {
            Self::Hfp(peer) => peer.poll_action().map(PeerAction::Hfp),
            Self::Hsp(peer) => peer.poll_action().map(PeerAction::Hsp),
        }
    }

    fn register_psms(
        &self,
        stack: &mut impl bt_classic_core::StackOps,
    ) -> Result<(), bt_classic_core::Error> {
        match self {
            Self::Hfp(peer) => peer.register_psms(stack),
            Self::Hsp(peer) => peer.register_psms(stack),
        }
    }

    fn service_level_connection(&mut self) -> bool {
        match self {
            Self::Hfp(peer) => {
                let mut seen = false;
                while let Some(event) = peer.poll_event() {
                    seen |= matches!(event, HfpEvent::ServiceLevelConnection { .. });
                }
                seen
            }
            Self::Hsp(peer) => {
                let mut seen = false;
                while let Some(event) = peer.poll_event() {
                    seen |= matches!(event, HspEvent::ServiceLevelConnection { .. });
                }
                seen
            }
        }
    }
}

struct Harness {
    pair: Pair,
    gateway: GatewayCore<'static>,
    rfcomm: GatewayRfcommSession,
    peer: Peer,
    profile: AudioProfile,
    pending_gateway: PendingActions,
    pending_b: PendingL2cap,
    sco_b: PendingSco,
    now: Instant,
}

impl Harness {
    fn new(profile: AudioProfile) -> Self {
        Self::with_mode(profile, false)
    }

    /// An Audio Gateway that initiates the SLC to a listening peer.
    fn ag_initiated(profile: AudioProfile) -> Self {
        Self::with_mode(profile, true)
    }

    fn with_mode(profile: AudioProfile, initiate: bool) -> Self {
        let mut a_config = bt_classic_core::StackConfig::default();
        a_config.sdp.server = Some(&AG_RECORDS);
        let mut b_config = bt_classic_core::StackConfig::default();
        if initiate {
            b_config.sdp.server = Some(peer_database(profile));
        }
        let mut pair = Pair::with_configs(1024, a_config, b_config);

        let now = pair.now;
        let handle = pair.handle;
        let mut gateway = GatewayCore::new(
            HfpConfig::audio_gateway(HFP_CHANNEL),
            HspConfig::audio_gateway(HSP_CHANNEL),
            shared_pcm::pcm_i16(),
            shared_pcm::pcm_u8(),
        )
        .unwrap();
        let mut rfcomm = GatewayRfcommSession::new(RfcommConfig::default()).unwrap();
        let mut peer = Peer::new(profile);
        rfcomm.register_psms(&mut pair.a).unwrap();
        peer.register_psms(&mut pair.b).unwrap();

        let connected = Event::Connected {
            handle,
            addr: PEER_A,
            role: Role::Central,
        };
        rfcomm.handle_core_event(now, &connected).unwrap();
        gateway
            .handle_core_event(now, &connected, &mut rfcomm)
            .unwrap();
        peer.handle_core_event(
            now,
            &CoreRecord::Connected {
                handle,
                addr: PEER_B,
            },
        );
        gateway.listen(now, &mut rfcomm).unwrap();
        if initiate {
            peer.listen(now);
            match profile {
                AudioProfile::Hfp => gateway.connect_hfp(now, PEER_A).unwrap(),
                AudioProfile::Hsp => gateway.connect_hsp(now, PEER_A).unwrap(),
            }
        } else {
            peer.connect(now);
        }

        let mut harness = Self {
            pair,
            gateway,
            rfcomm,
            peer,
            profile,
            pending_gateway: PendingActions::default(),
            pending_b: PendingL2cap::default(),
            sco_b: PendingSco::new(true),
            now,
        };
        harness.run();
        harness
    }

    fn handle_core_event(&mut self, event: &Event<'_>) {
        let session_event = matches!(event, Event::Connected { .. } | Event::Disconnected { .. })
            || event.l2cap().is_some();
        if session_event {
            let disconnected = matches!(event, Event::Disconnected { .. });
            let _ = self.rfcomm.handle_core_event(self.now, event);
            if disconnected {
                while self.rfcomm.poll_event().is_some() {}
                self.gateway.clear_dlcis();
            } else {
                self.drain_rfcomm();
            }
        }
        let _ = self
            .gateway
            .handle_core_event(self.now, event, &mut self.rfcomm);
    }

    #[allow(clippy::while_let_loop)]
    fn drain_rfcomm(&mut self) {
        loop {
            let Some(event) = self.rfcomm.poll_event() else {
                break;
            };
            let incoming = match &event {
                RfcommEvent::Incoming {
                    dlci,
                    server_channel,
                    ..
                } => Some((*dlci, *server_channel)),
                _ => None,
            };
            self.gateway.handle_rfcomm_event(self.now, &event);
            if let Some((dlci, server_channel)) = incoming {
                let result = if self.gateway.claim_incoming(dlci, server_channel) {
                    self.rfcomm.accept(self.now, dlci)
                } else {
                    self.rfcomm.reject(self.now, dlci)
                };
                result.expect("route the inbound DLC");
            }
        }
    }

    fn run(&mut self) {
        for _ in 0..64 {
            for record in drain_core(&mut self.pair.a) {
                self.handle_core_event(&record.event());
            }
            let peer_records = drain_core(&mut self.pair.b);
            for record in &peer_records {
                self.peer.handle_core_event(self.now, record);
            }

            self.pending_gateway
                .retry(&mut self.pair.a, self.now)
                .expect("retry gateway actions");
            self.pending_b
                .retry(&mut self.pair.b, self.now)
                .expect("retry peer actions");

            while let Some(action) = self.gateway.poll_action(&mut self.rfcomm) {
                action
                    .apply(&mut self.pair.a, self.now, &mut self.pending_gateway)
                    .unwrap();
            }
            while let Some(action) = self.peer.poll_action() {
                match action {
                    PeerAction::Hfp(action) => shared_hfp::apply_action(
                        &mut self.pair.b,
                        self.now,
                        action,
                        &mut self.pending_b,
                        &mut self.sco_b,
                    )
                    .unwrap(),
                    PeerAction::Hsp(action) => shared_hsp::apply_action(
                        &mut self.pair.b,
                        self.now,
                        action,
                        &mut self.pending_b,
                        &mut self.sco_b,
                    )
                    .unwrap(),
                }
            }

            let gateway_events: Vec<_> = std::iter::from_fn(|| self.gateway.poll_event()).collect();
            let _ = self.peer.service_level_connection();
            let established = gateway_events.iter().any(|event| self.is_slc(event));

            self.pair.pump();

            if established {
                return;
            }
        }
        panic!("the combined gateway did not establish a service-level connection");
    }

    fn is_slc(&self, event: &AudioGatewayEvent) -> bool {
        matches!(
            (self.profile, event),
            (
                AudioProfile::Hfp,
                AudioGatewayEvent::Hfp(HfpEvent::ServiceLevelConnection { .. }),
            ) | (
                AudioProfile::Hsp,
                AudioGatewayEvent::Hsp(HspEvent::ServiceLevelConnection { .. }),
            )
        )
    }
}

#[test]
fn hands_free_reaches_the_hfp_engine() {
    let mut harness = Harness::new(AudioProfile::Hfp);
    assert!(harness.gateway.is_listening());
    assert_eq!(harness.gateway.active_profile(), Some(AudioProfile::Hfp));
    assert!(harness.gateway.hfp().is_connected());
    assert!(!harness.gateway.hsp().is_connected());
    assert_eq!(
        harness.gateway.server_channel(AudioProfile::Hfp),
        HFP_CHANNEL
    );
    assert_eq!(
        harness.gateway.server_channel(AudioProfile::Hsp),
        HSP_CHANNEL
    );

    // The shared session survives the HFP session going away.
    harness
        .gateway
        .disconnect(harness.now, &mut harness.rfcomm)
        .unwrap();
    assert_eq!(harness.gateway.active_profile(), None);
}

#[test]
fn headset_reaches_the_hsp_engine() {
    let mut harness = Harness::new(AudioProfile::Hsp);
    assert_eq!(harness.gateway.active_profile(), Some(AudioProfile::Hsp));
    assert!(harness.gateway.hsp().is_connected());
    assert!(!harness.gateway.hfp().is_connected());
}

#[test]
fn gateway_can_initiate_the_hfp_slc() {
    let mut harness = Harness::ag_initiated(AudioProfile::Hfp);
    assert_eq!(harness.gateway.active_profile(), Some(AudioProfile::Hfp));
    assert!(harness.gateway.hfp().is_connected());
    assert!(!harness.gateway.hsp().is_connected());
}

#[test]
fn gateway_can_initiate_the_hsp_slc() {
    let mut harness = Harness::ag_initiated(AudioProfile::Hsp);
    assert_eq!(harness.gateway.active_profile(), Some(AudioProfile::Hsp));
    assert!(harness.gateway.hsp().is_connected());
    assert!(!harness.gateway.hfp().is_connected());
}

#[test]
fn security_state_reaches_the_engines() {
    // The combined gateway must forward `AuthenticationComplete` (and
    // `EncryptionChanged`) to both engines. Otherwise a profile configured to
    // require an authenticated link never leaves `WaitingForSecurity`, and an
    // AG-initiated SLC never starts its SDP discovery.
    let mut hfp = HfpConfig::audio_gateway(HFP_CHANNEL);
    hfp.security = Some(SecurityRequirements::authenticated());
    let mut hsp = HspConfig::audio_gateway(HSP_CHANNEL);
    hsp.security = Some(SecurityRequirements::authenticated());

    let mut gateway = GatewayCore::new(hfp, hsp, shared_pcm::pcm_i16(), shared_pcm::pcm_u8())
        .expect("valid gateway configuration");
    let mut rfcomm = GatewayRfcommSession::new(RfcommConfig::default()).unwrap();
    let now = Instant::from_micros(0);
    let handle = ConnHandle::new(1).expect("valid handle");
    let connected = Event::Connected {
        handle,
        addr: PEER_A,
        role: Role::Central,
    };

    gateway.listen(now, &mut rfcomm).unwrap();
    rfcomm.handle_core_event(now, &connected).unwrap();
    gateway
        .handle_core_event(now, &connected, &mut rfcomm)
        .unwrap();
    gateway.connect_hfp(now, PEER_A).unwrap();

    // The link is not authenticated yet, so the engine waits instead of
    // starting SDP.
    assert!(!drains_to_sdp(&mut gateway, &mut rfcomm));

    gateway
        .handle_core_event(
            now,
            &Event::AuthenticationComplete {
                handle: Some(handle),
                addr: PEER_A,
                status: Status::SUCCESS,
                security: SecurityState {
                    authenticated: true,
                    ..SecurityState::NONE
                },
            },
            &mut rfcomm,
        )
        .unwrap();

    assert!(
        drains_to_sdp(&mut gateway, &mut rfcomm),
        "the gateway must forward AuthenticationComplete to the profiles"
    );
}

fn drains_to_sdp(gateway: &mut GatewayCore<'static>, rfcomm: &mut GatewayRfcommSession) -> bool {
    let mut found = false;
    while let Some(action) = gateway.poll_action(rfcomm) {
        if matches!(
            action,
            AudioGatewayAction::Hfp(HfpAction::L2cap(L2capAction::SdpConnect { .. }))
        ) {
            found = true;
        }
    }
    found
}
