//! Profiles share one core event stream.
//!
//! Every profile facade maps the same core events, so a channel that belongs to
//! one profile is also visible to the others. Facades must ignore events for
//! PSMs and CIDs they do not own instead of rejecting or disconnecting them.

mod support;

use bt_classic_a2dp::{A2dpAction, A2dpInput, A2dpSource, AVDTP_PSM, SourceConfig};
use bt_classic_avrcp::{AvrcpAction, AvrcpConfig, AvrcpController, AvrcpInput, CONTROL_PSM};
use bt_classic_core::{
    ChannelDirection, ChannelId, ConnHandle, ConnectionResult, Event, Instant, L2capChannelParams,
    PendingActions,
};
use support::{fake_controller::FakeController, stack::initialized};

const MTU: u16 = 672;

fn source() -> A2dpSource {
    A2dpSource::new(SourceConfig::default()).expect("A2DP source configuration")
}

fn controller() -> AvrcpController {
    AvrcpController::new(AvrcpConfig {
        browsing: false,
        ..AvrcpConfig::default()
    })
    .expect("AVRCP controller configuration")
}

fn feed_a2dp(source: &mut A2dpSource, now: Instant, event: &Event<'_>) {
    if let Some(input) = A2dpInput::from_event(event) {
        source.handle_core_event(now, input).unwrap();
    }
}

fn feed_avrcp(controller: &mut AvrcpController, now: Instant, event: &Event<'_>) {
    if let Some(input) = AvrcpInput::from_event(event) {
        controller.handle_core_event(now, input).unwrap();
    }
}

fn handle() -> ConnHandle {
    ConnHandle::new(1).unwrap()
}

#[test]
fn a2dp_ignores_an_avrcp_channel_open() {
    // This used to queue a disconnect and tear the AVRCP control channel down.
    let now = Instant::from_micros(0);
    let handle = handle();
    let cid = ChannelId::new(0x0040).unwrap();
    let event = Event::L2capChannelOpened {
        handle,
        cid,
        psm: CONTROL_PSM,
        mtu: MTU,
        direction: ChannelDirection::Outbound,
    };

    let mut source = source();
    feed_a2dp(&mut source, now, &event);
    assert!(
        source.poll_action().is_none(),
        "A2DP must not disconnect a foreign channel"
    );
}

#[test]
fn a2dp_ignores_an_avrcp_channel_request() {
    let now = Instant::from_micros(0);
    let handle = handle();
    let cid = ChannelId::new(0x0040).unwrap();
    let event = Event::L2capChannelRequest {
        handle,
        cid,
        psm: CONTROL_PSM,
    };

    let mut source = source();
    feed_a2dp(&mut source, now, &event);
    assert!(
        source.poll_action().is_none(),
        "A2DP must not reject another profile's PSM"
    );

    // The owning controller rejects it because it only connects outbound.
    let mut controller = controller();
    feed_avrcp(&mut controller, now, &event);
    assert!(matches!(
        controller.poll_action(),
        Some(AvrcpAction::L2capReject { cid: rejected, .. }) if rejected == cid
    ));
}

#[test]
fn a2dp_ignores_data_on_a_foreign_channel() {
    let now = Instant::from_micros(0);
    let handle = handle();
    let cid = ChannelId::new(0x0040).unwrap();
    let event = Event::L2capData {
        handle,
        cid,
        data: &[0x01, 0x02, 0x03],
    };

    let mut source = source();
    feed_a2dp(&mut source, now, &event);
    assert!(
        source.poll_event().is_none(),
        "foreign data must not produce an A2DP protocol error"
    );
}

#[test]
fn avrcp_ignores_avdtp_channel_events() {
    let now = Instant::from_micros(0);
    let handle = handle();
    let cid = ChannelId::new(0x0041).unwrap();

    let mut controller = controller();
    let opened = Event::L2capChannelOpened {
        handle,
        cid,
        psm: AVDTP_PSM,
        mtu: MTU,
        direction: ChannelDirection::Outbound,
    };
    feed_avrcp(&mut controller, now, &opened);
    assert!(
        controller.poll_action().is_none(),
        "AVRCP must not act on an AVDTP channel"
    );
    assert!(
        controller.handle().is_none(),
        "AVRCP must not bind the link handle to a foreign channel"
    );

    let request = Event::L2capChannelRequest {
        handle,
        cid,
        psm: AVDTP_PSM,
    };
    feed_avrcp(&mut controller, now, &request);
    assert!(
        controller.poll_action().is_none(),
        "AVRCP must not reject the AVDTP PSM"
    );

    // The owning source accepts its own request.
    let mut source = source();
    feed_a2dp(&mut source, now, &request);
    assert!(matches!(
        source.poll_action(),
        Some(A2dpAction::L2capAccept { cid: accepted, .. }) if accepted == cid
    ));
}

#[test]
fn accept_and_reject_are_no_ops_after_the_channel_closed() {
    let now = Instant::from_micros(0);
    let fake = FakeController::default();
    let mut stack = initialized(&fake, now);
    let cid = ChannelId::new(0x00ff).unwrap();
    let mut pending = PendingActions::default();

    assert!(
        A2dpAction::L2capReject {
            cid,
            result: ConnectionResult::NoResourcesAvailable,
        }
        .apply(&mut stack, now, &mut pending)
        .is_ok()
    );
    assert!(
        A2dpAction::L2capAccept {
            cid,
            params: L2capChannelParams::basic(MTU),
        }
        .apply(&mut stack, now, &mut pending)
        .is_ok()
    );
    assert!(
        AvrcpAction::L2capReject {
            cid,
            result: ConnectionResult::NoResourcesAvailable,
        }
        .apply(&mut stack, now, &mut pending)
        .is_ok()
    );
    assert!(
        AvrcpAction::L2capAccept {
            cid,
            params: L2capChannelParams::basic(MTU),
        }
        .apply(&mut stack, now, &mut pending)
        .is_ok()
    );
}
