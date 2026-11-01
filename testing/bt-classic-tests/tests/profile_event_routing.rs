//! Profiles share one core event stream.
//!
//! Every profile facade maps the same core events, so a channel that belongs to
//! one profile is also visible to the others. Facades must ignore events for
//! PSMs and CIDs they do not own instead of rejecting or disconnecting them.

mod support;

use bt_classic_a2dp::{A2dpInput, A2dpSource, AVDTP_PSM, SourceConfig};
use bt_classic_avrcp::{AvrcpConfig, AvrcpController, AvrcpInput, BROWSING_PSM, CONTROL_PSM};
use bt_classic_core::{
    ChannelDirection, ChannelId, ConnHandle, ConnectionResult, Event, Instant, L2capAction,
    L2capChannelParams, PendingActions,
};
use bt_classic_hfp::{
    DefaultHfpHandsFree, DefaultHspHeadset, HfpConfig, HfpFacade, HfpInput, HspConfig, HspFacade,
    HspInput,
};
use bt_classic_hid::{
    CONTROL_PSM as HID_CONTROL_PSM, DefaultHidDevice, DefaultHidHost, HidDeviceConfig,
    HidHostConfig, HidInput, INTERRUPT_PSM as HID_INTERRUPT_PSM,
};
use bt_classic_obex::{DefaultObexSession, ObexConfig, ObexInput, ObexRole};
use bt_classic_rfcomm::{DefaultRfcommSession, RfcommConfig, RfcommInput};
use bt_classic_tests::support::pcm as shared_pcm;
use support::{fake_controller::FakeController, stack::initialized};

const MTU: u16 = 672;

fn source() -> A2dpSource<'static> {
    A2dpSource::new(
        SourceConfig::default(),
        bt_classic_tests::support::pcm::pcm_ring_i16(bt_classic_a2dp::source::DEFAULT_PCM_SAMPLES),
    )
    .expect("A2DP source configuration")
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
        Some(L2capAction::Reject { cid: rejected, .. }) if rejected == cid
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
        Some(L2capAction::Accept { cid: accepted, .. }) if accepted == cid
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
        L2capAction::Reject {
            cid,
            result: ConnectionResult::NoResourcesAvailable,
        }
        .apply(&mut stack, now, &mut pending)
        .is_ok()
    );
    assert!(
        L2capAction::Accept {
            cid,
            params: L2capChannelParams::basic(MTU),
        }
        .apply(&mut stack, now, &mut pending)
        .is_ok()
    );
}

#[test]
fn shared_actions_treat_missing_links_and_channels_as_no_ops() {
    let now = Instant::from_micros(0);
    let fake = FakeController::default();
    let mut stack = initialized(&fake, now);
    let handle = ConnHandle::new(0x00ab).unwrap();
    let cid = ChannelId::new(0x00ff).unwrap();
    let mut pending = PendingActions::default();
    let params = L2capChannelParams::basic(MTU);

    assert!(
        L2capAction::SdpConnect { handle }
            .apply(&mut stack, now, &mut pending)
            .is_ok()
    );
    assert!(
        L2capAction::SdpDisconnect { handle }
            .apply(&mut stack, now, &mut pending)
            .is_ok()
    );
    assert!(
        L2capAction::Connect {
            handle,
            psm: 0x0019,
            params,
        }
        .apply(&mut stack, now, &mut pending)
        .is_ok()
    );
    assert!(
        L2capAction::Accept { cid, params }
            .apply(&mut stack, now, &mut pending)
            .is_ok()
    );
    assert!(
        L2capAction::Reject {
            cid,
            result: ConnectionResult::NoResourcesAvailable,
        }
        .apply(&mut stack, now, &mut pending)
        .is_ok()
    );
    assert!(
        L2capAction::Send { cid, data: &[0x01] }
            .apply(&mut stack, now, &mut pending)
            .is_ok()
    );
    assert!(
        L2capAction::Disconnect { cid }
            .apply(&mut stack, now, &mut pending)
            .is_ok()
    );

    // Search and continue have no deferred form and report the missing link.
    assert!(matches!(
        L2capAction::SdpSearch {
            handle,
            pattern: &[bt_classic_core::Uuid::Uuid16(0x1101)],
            attributes: &[bt_classic_core::AttributeRange::single(0x0000)],
            max_bytes: MTU,
        }
        .apply(&mut stack, now, &mut pending),
        Err(bt_classic_core::Error::NotFound)
    ));
    assert!(matches!(
        L2capAction::SdpContinue { handle }.apply(&mut stack, now, &mut pending),
        Err(bt_classic_core::Error::NotFound)
    ));
    assert!(pending.is_empty());
}

/// One profile facade, normalised so the routing matrix can drive all of them.
enum Facade {
    A2dp(Box<A2dpSource<'static>>),
    Avrcp(Box<AvrcpController>),
    Obex(Box<DefaultObexSession>),
    Rfcomm(Box<DefaultRfcommSession>),
    Hfp(Box<DefaultHfpHandsFree<'static>>),
    Hsp(Box<DefaultHspHeadset<'static>>),
    HidHost(Box<DefaultHidHost>),
    HidDevice(Box<DefaultHidDevice>),
}

impl Facade {
    fn all() -> [Self; 8] {
        [
            Self::A2dp(Box::new(source())),
            Self::Avrcp(Box::new(controller())),
            Self::Obex(Box::new(
                DefaultObexSession::new(ObexRole::Client, ObexConfig::default())
                    .expect("OBEX client configuration"),
            )),
            Self::Rfcomm(Box::new(
                DefaultRfcommSession::new(RfcommConfig::default()).expect("RFCOMM configuration"),
            )),
            Self::Hfp(Box::new(
                DefaultHfpHandsFree::new(HfpConfig::default(), shared_pcm::pcm_i16())
                    .expect("HFP configuration"),
            )),
            Self::Hsp(Box::new(
                DefaultHspHeadset::new(HspConfig::default(), shared_pcm::pcm_u8())
                    .expect("HSP configuration"),
            )),
            Self::HidHost(Box::new(
                DefaultHidHost::new(HidHostConfig::default()).expect("HID host configuration"),
            )),
            Self::HidDevice(Box::new(
                DefaultHidDevice::new(HidDeviceConfig::default())
                    .expect("HID device configuration"),
            )),
        ]
    }

    /// Returns whether this facade registered `psm` (or handles it through a
    /// composed layer such as RFCOMM).
    fn owns(&self, psm: u16) -> bool {
        match self {
            Self::A2dp(_) => psm == AVDTP_PSM,
            Self::Avrcp(_) => psm == CONTROL_PSM || psm == BROWSING_PSM,
            Self::Obex(_) => psm == bt_classic_obex::PSM,
            Self::Rfcomm(_) | Self::Hfp(_) | Self::Hsp(_) => psm == bt_classic_rfcomm::PSM,
            Self::HidHost(_) | Self::HidDevice(_) => {
                psm == HID_CONTROL_PSM || psm == HID_INTERRUPT_PSM
            }
        }
    }

    /// Feeds one core event and returns whether the facade emitted an action.
    fn feed(&mut self, now: Instant, event: &Event<'_>) -> bool {
        match self {
            Self::A2dp(profile) => {
                if let Some(input) = A2dpInput::from_event(event) {
                    profile
                        .handle_core_event(now, input)
                        .expect("A2DP must accept the event");
                }
                profile.poll_action().is_some()
            }
            Self::Avrcp(profile) => {
                if let Some(input) = AvrcpInput::from_event(event) {
                    profile
                        .handle_core_event(now, input)
                        .expect("AVRCP must accept the event");
                }
                profile.poll_action().is_some()
            }
            Self::Obex(profile) => {
                if let Some(input) = ObexInput::from_event(event) {
                    profile
                        .handle_core_event(now, input)
                        .expect("OBEX must accept the event");
                }
                profile.poll_action().is_some()
            }
            Self::Rfcomm(profile) => {
                if let Some(input) = RfcommInput::from_event(event) {
                    profile
                        .handle_core_event(now, input)
                        .expect("RFCOMM must accept the event");
                }
                profile.poll_action().is_some()
            }
            Self::Hfp(profile) => {
                if let Some(input) = HfpInput::from_event(event) {
                    profile
                        .handle_core_event(now, input)
                        .expect("HFP must accept the event");
                }
                profile.poll_action().is_some()
            }
            Self::Hsp(profile) => {
                if let Some(input) = HspInput::from_event(event) {
                    profile
                        .handle_core_event(now, input)
                        .expect("HSP must accept the event");
                }
                profile.poll_action().is_some()
            }
            Self::HidHost(profile) => {
                if let Some(input) = HidInput::from_event(event) {
                    profile
                        .handle_core_event(now, input)
                        .expect("HID host must accept the event");
                }
                profile.poll_action().is_some()
            }
            Self::HidDevice(profile) => {
                if let Some(input) = HidInput::from_event(event) {
                    profile
                        .handle_core_event(now, input)
                        .expect("HID device must accept the event");
                }
                profile.poll_action().is_some()
            }
        }
    }
}

#[test]
fn every_facade_ignores_channels_it_does_not_own() {
    let now = Instant::from_micros(0);
    let handle = handle();
    let cid = ChannelId::new(0x0060).unwrap();
    let psms = [
        AVDTP_PSM,
        CONTROL_PSM,
        BROWSING_PSM,
        bt_classic_obex::PSM,
        bt_classic_rfcomm::PSM,
        HID_CONTROL_PSM,
        HID_INTERRUPT_PSM,
    ];

    for psm in psms {
        let events = [
            Event::L2capChannelRequest { handle, cid, psm },
            Event::L2capChannelOpened {
                handle,
                cid,
                psm,
                mtu: MTU,
                direction: ChannelDirection::Outbound,
            },
            Event::L2capData {
                handle,
                cid,
                data: &[0x01, 0x02, 0x03],
            },
        ];

        for event in events {
            let mut facades = Facade::all();
            for (index, facade) in facades.iter_mut().enumerate() {
                let emitted = facade.feed(now, &event);
                if !facade.owns(psm) {
                    assert!(
                        !emitted,
                        "facade {index} must ignore a foreign PSM {psm:#06x}",
                    );
                }
            }
        }
    }
}
