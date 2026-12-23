//! Standalone facades share a link without sharing SDP transactions.
//!
//! A2DP and HFP both discover their peer's service record over the SDP client.
//! The core allows one SDP client per link, so the second profile queues its
//! connect until the first transaction closes. Each profile's actions are
//! applied with its own owner and routed events are dispatched by owner, so
//! neither profile observes the other's SDP transaction.

mod support;

use bt_classic_a2dp::{A2dpEvent, A2dpSource, SourceConfig, SourceState, sdp as a2dp_sdp};
use bt_classic_core::{
    CoreEventHandler, Event, HostConfig, OwnerId, Psm, PsmPolicy, ServiceRecord, ServiceSet,
    sdp_services_from_records,
};
use bt_classic_hfp::{
    DefaultHfpHandsFree, HfpConfig, HfpEvent, HfpFacade, HfpState, ServerChannel,
};
use bt_classic_tests::support::{
    a2dp as shared_a2dp, hfp as shared_hfp, pcm,
    pending::{PendingL2cap, PendingSco},
    record::{CoreRecord, drain_routed_core},
};
use bt_core::Role;
use support::stack::{PEER_A, Pair};

const A2DP_OWNER: OwnerId = OwnerId::new(1);
const HFP_OWNER: OwnerId = OwnerId::new(2);
const HFP_CHANNEL: u8 = 3;

static HFP_RECORD: ServiceRecord =
    bt_classic_hfp::hfp_audio_gateway_record!(HFP_CHANNEL, 0x01eb, 0x0105);
static SERVICES: ServiceSet = sdp_services_from_records![a2dp_sdp::AUDIO_SINK_RECORD, HFP_RECORD];

#[test]
fn standalone_a2dp_and_hfp_discover_concurrently_without_crosstalk() {
    let mut server = HostConfig::default();
    server.sdp.services = SERVICES;
    let mut pair = Pair::with_configs(1024, HostConfig::default(), server);
    pair.b
        .register_psm(Psm::AVDTP, PsmPolicy::accepting(672))
        .unwrap();
    let handle = pair.handle;
    let now = pair.now;

    let mut source: bt_classic_a2dp::DefaultSource<'_> = A2dpSource::new(
        SourceConfig::default(),
        pcm::pcm_ring_i16(bt_classic_a2dp::source::DEFAULT_PCM_SAMPLES),
    )
    .unwrap();
    let mut hands_free = DefaultHfpHandsFree::new(
        HfpConfig {
            server_channel: ServerChannel::new(HFP_CHANNEL).unwrap(),
            ..HfpConfig::hands_free()
        },
        pcm::pcm_i16(),
    )
    .unwrap();

    let connected = Event::Connected {
        handle,
        addr: PEER_A,
        role: Role::Central,
        encryption: Default::default(),
    };
    source.handle_core_event(now, &connected).unwrap();
    CoreEventHandler::handle_core_event(&mut hands_free, now, &connected).unwrap();
    source.connect(now, PEER_A).unwrap();
    hands_free.connect(now, PEER_A).unwrap();
    assert_eq!(source.state(), SourceState::Discovering);
    assert_eq!(hands_free.state(), HfpState::Discovering);

    let mut pending = PendingL2cap::default();
    let mut pending_sco = PendingSco::new(false);
    let mut errors = Vec::new();
    let mut a2dp_complete = false;
    let mut hfp_complete = false;

    for _ in 0..128 {
        pair.pump();
        for routed in drain_routed_core(&mut pair.a) {
            if matches!(routed.record, CoreRecord::SdpComplete { .. }) {
                match routed.owner {
                    Some(owner) if owner == A2DP_OWNER => a2dp_complete = true,
                    Some(owner) if owner == HFP_OWNER => hfp_complete = true,
                    other => errors.push(format!("unexpected SDP owner {other:?}")),
                }
            }
            if (routed.owner.is_none() || routed.owner == Some(A2DP_OWNER))
                && let Some(input) = shared_a2dp::input(&routed.record)
                && let Err(error) = source.handle_core_event(now, &input)
            {
                errors.push(format!("A2DP: {error:?}"));
            }
            if (routed.owner.is_none() || routed.owner == Some(HFP_OWNER))
                && let Some(input) = shared_hfp::input(&routed.record)
                && let Err(error) =
                    CoreEventHandler::handle_core_event(&mut hands_free, now, &input)
            {
                errors.push(format!("HFP: {error:?}"));
            }
        }
        while let Some(action) = source.poll_action() {
            shared_a2dp::apply_action_for(&mut pair.a, now, action, &mut pending, A2DP_OWNER)
                .unwrap();
        }
        while let Some(action) = hands_free.poll_action() {
            shared_hfp::apply_action_for(
                &mut pair.a,
                now,
                action,
                &mut pending,
                &mut pending_sco,
                HFP_OWNER,
            )
            .unwrap();
        }
        pending_sco.retry(&mut pair.a).unwrap();
        pending.retry(&mut pair.a, now).unwrap();

        while let Some(event) = source.poll_event() {
            if matches!(event, A2dpEvent::Error(_)) {
                errors.push(format!("A2DP: {event:?}"));
            }
        }
        while let Some(event) = hands_free.poll_event() {
            if matches!(event, HfpEvent::Error(_)) {
                errors.push(format!("HFP: {event:?}"));
            }
        }

        if a2dp_complete && hfp_complete {
            break;
        }
    }

    assert!(errors.is_empty(), "profile errors: {errors:?}");
    assert!(a2dp_complete, "A2DP did not observe its own SDP completion");
    assert!(hfp_complete, "HFP did not observe its own SDP completion");
    assert_ne!(source.state(), SourceState::Idle);
    assert_ne!(hands_free.state(), HfpState::Idle);
    assert_eq!(pair.a.sdp_owner(handle), Some(HFP_OWNER));
}
