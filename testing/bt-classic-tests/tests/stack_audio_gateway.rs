//! Two-stack test for the combined HFP/HSP Audio Gateway.
//!
//! The gateway advertises one RFCOMM server channel per profile, so an HFP
//! hands-free unit and an HSP headset each reach their own engine through one
//! shared RFCOMM session.

mod support;

use bt_classic_core::{Instant, PendingActions, PsmPolicy, ServiceRecord};
use bt_classic_hfp::{
    AudioGatewayEvent, AudioGatewayInput, AudioProfile, DefaultAudioGateway, HfpConfig, HfpEvent,
    HfpFacade, HfpHandsFree, HfpInput, HspConfig, HspEvent, HspFacade, HspHeadset, HspInput,
};
use bt_classic_rfcomm::RfcommInput;
use bt_classic_tests::support::{
    hfp as shared_hfp, hsp as shared_hsp,
    pending::{PendingL2cap, PendingSco},
    record::{CoreRecord, drain_core},
};
use support::stack::{PEER_A, PEER_B, Pair};

const RFCOMM_PSM: u16 = 0x0003;
const HFP_CHANNEL: u8 = 3;
const HSP_CHANNEL: u8 = 4;
/// The peers' own server channels, used when the Audio Gateway initiates.
const HF_CHANNEL: u8 = 7;
const HS_CHANNEL: u8 = 8;
const AG_FEATURES: u16 = 0x01eb;
const AG_VERSION: u16 = 0x0105;
const HF_FEATURES: u16 = 0x0077;

static HFP_RECORDS: [ServiceRecord; 1] =
    *bt_classic_hfp::hfp_audio_gateway_record!(HFP_CHANNEL, AG_FEATURES, AG_VERSION);
static HSP_RECORDS: [ServiceRecord; 1] = *bt_classic_hfp::hsp_audio_gateway_record!(HSP_CHANNEL);
static AG_RECORDS: [ServiceRecord; 2] = [HFP_RECORDS[0], HSP_RECORDS[0]];
static HF_RECORDS: [ServiceRecord; 1] =
    *bt_classic_hfp::hfp_hands_free_record!(HF_CHANNEL, HF_FEATURES, AG_VERSION);
static HS_RECORDS: [ServiceRecord; 1] = *bt_classic_hfp::hsp_headset_record!(HS_CHANNEL);

fn peer_database(profile: AudioProfile) -> &'static [ServiceRecord] {
    match profile {
        AudioProfile::Hfp => &HF_RECORDS,
        AudioProfile::Hsp => &HS_RECORDS,
    }
}

fn gateway_input(record: &CoreRecord) -> Option<AudioGatewayInput<'_>> {
    Some(AudioGatewayInput {
        rfcomm: rfcomm_input(record),
        hfp: shared_hfp::input(record),
        hsp: shared_hsp::input(record),
    })
}

fn rfcomm_input(record: &CoreRecord) -> Option<RfcommInput<'_>> {
    Some(match record {
        CoreRecord::Connected { handle, .. } => RfcommInput::Connected { handle: *handle },
        CoreRecord::Disconnected { handle, reason } => RfcommInput::Disconnected {
            handle: *handle,
            reason: *reason,
        },
        CoreRecord::Request { handle, cid, psm } => RfcommInput::L2capChannelRequest {
            handle: *handle,
            cid: *cid,
            psm: *psm,
        },
        CoreRecord::Opened {
            handle,
            cid,
            psm,
            mtu,
            direction,
        } => RfcommInput::L2capChannelOpened {
            handle: *handle,
            cid: *cid,
            psm: *psm,
            mtu: *mtu,
            direction: *direction,
        },
        CoreRecord::Data { handle, cid, data } => RfcommInput::L2capData {
            handle: *handle,
            cid: *cid,
            data,
        },
        CoreRecord::Closed {
            handle,
            cid,
            reason,
        } => RfcommInput::L2capChannelClosed {
            handle: *handle,
            cid: *cid,
            reason: *reason,
        },
        CoreRecord::TxReady { cid } => RfcommInput::L2capTxReady { cid: *cid },
        _ => return None,
    })
}

#[allow(clippy::large_enum_variant)]
enum Peer {
    Hfp(HfpHandsFree),
    Hsp(HspHeadset),
}

enum PeerAction<'a> {
    Hfp(bt_classic_hfp::HfpAction<'a>),
    Hsp(bt_classic_hfp::HspAction<'a>),
}

impl Peer {
    fn new(profile: AudioProfile) -> Self {
        match profile {
            AudioProfile::Hfp => Self::Hfp(
                HfpHandsFree::new(HfpConfig {
                    server_channel: HF_CHANNEL,
                    ..HfpConfig::hands_free()
                })
                .unwrap(),
            ),
            AudioProfile::Hsp => Self::Hsp(
                HspHeadset::new(HspConfig {
                    server_channel: HS_CHANNEL,
                    ..HspConfig::headset()
                })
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
                    peer.handle_core_event(now, input).unwrap();
                }
            }
            Self::Hsp(peer) => {
                if let Some(input) = shared_hsp::input(record) {
                    peer.handle_core_event(now, input).unwrap();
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
    gateway: DefaultAudioGateway,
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
        pair.a
            .register_psm(RFCOMM_PSM, PsmPolicy::manual(672))
            .unwrap();
        pair.b
            .register_psm(RFCOMM_PSM, PsmPolicy::manual(672))
            .unwrap();

        let now = pair.now;
        let handle = pair.handle;
        let mut gateway = DefaultAudioGateway::new(
            HfpConfig::audio_gateway(HFP_CHANNEL),
            HspConfig::audio_gateway(HSP_CHANNEL),
        )
        .unwrap();
        let mut peer = Peer::new(profile);

        gateway
            .handle_input(
                now,
                AudioGatewayInput {
                    rfcomm: Some(RfcommInput::Connected { handle }),
                    hfp: Some(HfpInput::Connected {
                        handle,
                        addr: PEER_A,
                    }),
                    hsp: Some(HspInput::Connected {
                        handle,
                        addr: PEER_A,
                    }),
                },
            )
            .unwrap();
        peer.handle_core_event(
            now,
            &CoreRecord::Connected {
                handle,
                addr: PEER_B,
            },
        );
        gateway.listen(now).unwrap();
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

    fn run(&mut self) {
        for _ in 0..64 {
            for record in drain_core(&mut self.pair.a) {
                if let Some(input) = gateway_input(&record) {
                    self.gateway.handle_input(self.now, input).unwrap();
                }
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

            while let Some(action) = self.gateway.poll_action(AudioProfile::Hfp) {
                action
                    .apply(&mut self.pair.a, self.now, &mut self.pending_gateway)
                    .unwrap();
            }
            while let Some(action) = self.gateway.poll_action(AudioProfile::Hsp) {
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
    assert_eq!(harness.gateway.active_profile(), Some(AudioProfile::Hfp));
    assert!(harness.gateway.is_connected(AudioProfile::Hfp));
    assert!(!harness.gateway.is_connected(AudioProfile::Hsp));
    assert_eq!(
        harness.gateway.server_channel(AudioProfile::Hfp),
        HFP_CHANNEL
    );
    assert_eq!(
        harness.gateway.server_channel(AudioProfile::Hsp),
        HSP_CHANNEL
    );

    // The shared session survives the HFP session going away.
    harness.gateway.disconnect(harness.now).unwrap();
    assert_eq!(harness.gateway.active_profile(), None);
}

#[test]
fn headset_reaches_the_hsp_engine() {
    let harness = Harness::new(AudioProfile::Hsp);
    assert_eq!(harness.gateway.active_profile(), Some(AudioProfile::Hsp));
    assert!(harness.gateway.is_connected(AudioProfile::Hsp));
    assert!(!harness.gateway.is_connected(AudioProfile::Hfp));
}

#[test]
fn gateway_can_initiate_the_hfp_slc() {
    let harness = Harness::ag_initiated(AudioProfile::Hfp);
    assert_eq!(harness.gateway.active_profile(), Some(AudioProfile::Hfp));
    assert!(harness.gateway.is_connected(AudioProfile::Hfp));
    assert!(!harness.gateway.is_connected(AudioProfile::Hsp));
}

#[test]
fn gateway_can_initiate_the_hsp_slc() {
    let harness = Harness::ag_initiated(AudioProfile::Hsp);
    assert_eq!(harness.gateway.active_profile(), Some(AudioProfile::Hsp));
    assert!(harness.gateway.is_connected(AudioProfile::Hsp));
    assert!(!harness.gateway.is_connected(AudioProfile::Hfp));
}
