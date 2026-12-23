//! Shared core-driven SDP probe discovery tests.
//!
//! A profile declares one [`SdpProbeDescriptor`] (search pattern, requested
//! attributes, maximum response size, and record decoder). `SdpProbe` drives
//! the connect/search/continue/disconnect lifecycle and emits ordinary
//! `L2capAction`s, which are applied with the profile's owner through
//! `PendingActions` and the core's owner routing.

mod support;

use bt_classic_core::{
    AttributeList, AttributeRange, HostConfig, OwnerId, PendingActions, SdpConfig, ServiceRecord,
    ServiceSet, drive_for, sdp::DiscoveryError, sdp::RecordView, sdp::SdpProbe,
    sdp::SdpProbeDescriptor, sdp::SdpProbeOutcome, sdp_services_from_records,
};
use bt_classic_spp::ServerChannel;
use bt_core::{Duration, well_known};
use support::stack::Pair;

static RECORD: ServiceRecord = bt_classic_spp::spp_record!(5);
static SERVICES: ServiceSet = sdp_services_from_records![RECORD];

static ATTRIBUTES: &[AttributeRange] = bt_classic_core::sdp_discovery_attributes![];

fn decode_spp(
    attributes: AttributeList<'_>,
    _context: &(),
) -> Result<Option<RecordInfo>, DiscoveryError> {
    let view = RecordView::new(attributes);
    if !view.has_class(well_known::SERIAL_PORT) {
        return Ok(None);
    }
    let Some(channel) = view.rfcomm_channel().and_then(ServerChannel::new) else {
        return Err(DiscoveryError::NotFound);
    };
    Ok(Some(RecordInfo { channel }))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RecordInfo {
    channel: ServerChannel,
}

const DESCRIPTOR: SdpProbeDescriptor<RecordInfo> =
    SdpProbeDescriptor::new(&[well_known::SERIAL_PORT], ATTRIBUTES, 512, decode_spp);

fn server_pair() -> Pair {
    let server = HostConfig {
        sdp: SdpConfig {
            services: SERVICES,
            ..SdpConfig::default()
        },
        ..HostConfig::default()
    };
    Pair::with_configs(1024, HostConfig::default(), server)
}

#[test]
fn core_probe_drives_discovery_with_owner_routing() {
    let mut pair = server_pair();
    let handle = pair.handle;
    let now = pair.now;
    const OWNER: OwnerId = OwnerId::new(1);

    let mut probe = SdpProbe::new(DESCRIPTOR);
    probe.start(handle).unwrap();
    let mut pending = PendingActions::new();
    let mut result = None;
    let mut sdp_events = 0usize;

    for _ in 0..128 {
        drive_for(&mut probe, OWNER, &mut pair.a, now, &mut pending).unwrap();
        pair.pump();
        while let Some(routed) = pair.a.poll_routed_event() {
            if routed.event.sdp().is_some() {
                sdp_events += 1;
                assert_eq!(
                    routed.owner,
                    Some(OWNER),
                    "SDP transaction events must be routed to the probe owner"
                );
            }
            if routed.event.sdp().is_some() || probe.is_active() {
                match probe.handle_event(&routed.event).unwrap() {
                    SdpProbeOutcome::Complete { info, .. } => result = Some(info),
                    SdpProbeOutcome::Record { .. } | SdpProbeOutcome::Ignored => {}
                }
            }
        }
        if let Some(info) = result {
            assert_eq!(info.channel, ServerChannel::new(5).unwrap());
            // Let the probe's queued disconnect reach the host.
            drive_for(&mut probe, OWNER, &mut pair.a, now, &mut pending).unwrap();
            pair.pump();
            break;
        }
    }

    let info = result.expect("probe did not complete discovery");
    assert_eq!(info.channel.get(), 5);
    assert!(sdp_events > 0, "no SDP events reached the probe");
    assert!(!probe.is_active());
    assert_eq!(
        pair.a.sdp_owner(handle),
        None,
        "completed discovery must release the owned SDP client"
    );
}

#[test]
fn concurrent_core_probes_queue_one_client_per_link_without_crosstalk() {
    let mut pair = server_pair();
    let handle = pair.handle;
    let now = pair.now;
    const OWNER_A: OwnerId = OwnerId::new(1);
    const OWNER_B: OwnerId = OwnerId::new(2);

    let mut probes = [
        (OWNER_A, SdpProbe::new(DESCRIPTOR), None),
        (OWNER_B, SdpProbe::new(DESCRIPTOR), None),
    ];
    for (_, probe, _) in &mut probes {
        probe.start(handle).unwrap();
    }
    let mut pending = PendingActions::new();

    for _ in 0..256 {
        for (owner, probe, _) in &mut probes {
            drive_for(probe, *owner, &mut pair.a, now, &mut pending).unwrap();
        }
        pair.pump();
        while let Some(routed) = pair.a.poll_routed_event() {
            for (owner, probe, result) in &mut probes {
                if routed.owner.is_some() && routed.owner != Some(*owner) {
                    continue;
                }
                match probe.handle_event(&routed.event) {
                    Ok(SdpProbeOutcome::Complete { info, .. }) => *result = Some(info),
                    Ok(SdpProbeOutcome::Record { .. } | SdpProbeOutcome::Ignored) => {}
                    Err(error) => panic!("probe {owner:?} failed: {error:?}"),
                }
            }
        }
        if probes.iter().all(|(_, _, result)| result.is_some()) {
            for (owner, probe, _) in &mut probes {
                drive_for(probe, *owner, &mut pair.a, now, &mut pending).unwrap();
            }
            pair.pump();
            break;
        }
    }

    for (owner, probe, result) in &mut probes {
        assert!(
            result.is_some(),
            "probe {owner:?} did not complete discovery"
        );
        assert_eq!(result.unwrap().channel.get(), 5);
        assert!(!probe.is_active());
        assert!(pair.a.sdp_owner(handle).is_none() || pair.a.sdp_owner(handle) == Some(*owner));
    }
    assert_eq!(pair.a.sdp_owner(handle), None);
}

#[test]
fn core_probe_reports_a_transaction_timeout_and_releases_the_channel() {
    let mut pair = server_pair();
    let handle = pair.handle;
    let now = pair.now;
    const OWNER: OwnerId = OwnerId::new(7);

    let mut probe = SdpProbe::new(DESCRIPTOR);
    probe.start(handle).unwrap();
    let mut pending = PendingActions::new();

    // Drive connect and let the peer open the SDP channel.
    drive_for(&mut probe, OWNER, &mut pair.a, now, &mut pending).unwrap();
    pair.pump();
    while let Some(routed) = pair.a.poll_routed_event() {
        let _ = probe.handle_event(&routed.event);
    }
    // The opened event queued the search; apply it without delivering it to
    // the server so the response never arrives.
    drive_for(&mut probe, OWNER, &mut pair.a, now, &mut pending).unwrap();
    assert!(probe.owns_transaction(handle));

    let timeout = Duration::from_micros(SdpConfig::default().response_timeout.as_micros() + 1_000);
    let after_timeout = now.wrapping_add(timeout);
    pair.a.handle_timeout(after_timeout);
    let mut timed_out = false;
    while let Some(routed) = pair.a.poll_routed_event() {
        if let Err(error) = probe.handle_event(&routed.event) {
            assert_eq!(
                error,
                DiscoveryError::Sdp(bt_classic_core::SdpError::Timeout)
            );
            timed_out = true;
        }
    }
    assert!(timed_out, "probe did not observe the SDP timeout");
    assert!(!probe.is_active());

    drive_for(&mut probe, OWNER, &mut pair.a, after_timeout, &mut pending).unwrap();
    pair.pump();
    while let Some(routed) = pair.a.poll_routed_event() {
        let _ = probe.handle_event(&routed.event);
    }
    assert_eq!(pair.a.sdp_owner(handle), None);
}
