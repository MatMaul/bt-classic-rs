//! Two-stack AVRCP tests: SDP discovery, AVCTP control, notifications,
//! absolute volume, metadata, browsing, timeouts, malformed input, and
//! teardown.

mod support;

use bt_classic_avrcp::{
    AvrcpConfig, AvrcpController, AvrcpCoverArt, AvrcpCoverArtConfig, AvrcpRole, AvrcpState,
    AvrcpStatus, AvrcpTarget, CoverArtKind, ElementAttributes, ImageHandle, NotificationEvent,
    PassthroughOperation, PlayStatus, TargetConfig, avrcp_target_record,
    pdu::{
        MEDIA_ATTRIBUTE_ARTIST, MEDIA_ATTRIBUTE_DEFAULT_COVER_ART, MEDIA_ATTRIBUTE_TITLE,
        PDU_GET_TOTAL_NUMBER_OF_ITEMS, PDU_SET_BROWSED_PLAYER, SCOPE_MEDIA_PLAYER,
    },
};
use bt_classic_core::{
    ChannelId, ChannelState, DEFAULT_MTU, ErtmParams, Event, HostConfig, L2capAction,
    L2capChannelParams, L2capMode, L2capModeMask, PendingActions, PsmPolicy, SdpConfig,
    SegmentedParams, ServiceRecord, ServiceSet, drive, sdp_services_from_records,
};
use bt_classic_obex::{ImageProperties, ResponseCode, bip_imaging_responder_record};
use bt_classic_tests::support::avrcp::{Seen, seen, seen_cover_art};
use bt_classic_tests::support::{avrcp as shared_avrcp, record::drain_core};
use bt_core::{Instant, PbFlag, Role};
use support::stack::{PEER_A, PEER_B, Pair, l2cap_pdu};

const CONTROL_PSM: u16 = 0x0017;
const BROWSING_PSM: u16 = 0x001b;
const COVER_ART_PSM: u16 = 0x1001;
const TARGET_FEATURES: u16 = 0x0171;
const COVER_ART_HANDLE: &str = "1234567";
const IMAGE_CHUNK: usize = 256;
const THUMBNAIL: &[u8] = b"\xff\xd8linked-thumbnail\xff\xd9";
const PROPERTIES: &[u8] = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<image-properties version=\"1.0\">\n<handle>1234567</handle>\n<name>cover.jpg</name>\n<format>JPEG</format>\n<size>700</size>\n<width>300</width>\n<height>300</height>\n<bits-per-pixel>24</bits-per-pixel>\n<encoding>JPEG</encoding>\n</image-properties>";

static AVRCP_RECORD: ServiceRecord =
    avrcp_target_record!(TARGET_FEATURES, bt_classic_avrcp::sdp::AVRCP_VERSION_1_6);
static BIP_RECORDS: [ServiceRecord; 1] = [bip_imaging_responder_record! {
    bearer: l2cap(COVER_ART_PSM),
}];
static TARGET_RECORDS: [ServiceRecord; 2] = [AVRCP_RECORD, BIP_RECORDS[0]];
static TARGET_DATABASE: ServiceSet =
    sdp_services_from_records![TARGET_RECORDS[0], TARGET_RECORDS[1]];

struct Harness {
    pair: Pair,
    controller: AvrcpController,
    target: AvrcpTarget,
    controller_cover: AvrcpCoverArt,
    target_cover: AvrcpCoverArt,
    controller_seen: Vec<Seen>,
    target_seen: Vec<Seen>,
    pending_a: PendingActions,
    pending_b: PendingActions,
    target_image: Vec<u8>,
    target_image_offset: usize,
    cover_art_properties: Vec<u8>,
    cover_art_image: Vec<u8>,
    cover_art_thumbnail: Vec<u8>,
}

impl Harness {
    fn new() -> Self {
        Self::with_options(true, L2capChannelParams::basic(DEFAULT_MTU))
    }

    fn with_srm(srm: bool) -> Self {
        Self::with_options(srm, L2capChannelParams::basic(DEFAULT_MTU))
    }

    /// Creates a harness whose AVCTP control channel uses `control_params` on
    /// both roles.
    fn with_control_params(control_params: L2capChannelParams) -> Self {
        Self::with_params(true, control_params, control_params)
    }

    /// Creates a harness whose controller prefers ERTM while the target only
    /// accepts Basic mode, exercising the mode fallback.
    fn with_control_fallback() -> Self {
        Self::with_params(
            true,
            L2capChannelParams::enhanced_retransmission(
                DEFAULT_MTU,
                SegmentedParams::new(),
                ErtmParams::new(),
            ),
            L2capChannelParams::basic(DEFAULT_MTU).with_accept_modes(L2capModeMask::BASIC),
        )
    }

    /// Creates a harness where the controller prefers Streaming mode while
    /// the target requests ERTM. ERTM has higher §5.4 state-1 precedence, so
    /// both sides settle on ERTM.
    fn with_control_following_ertm() -> Self {
        Self::with_params(
            true,
            L2capChannelParams::streaming(DEFAULT_MTU, SegmentedParams::new(), 100),
            L2capChannelParams::enhanced_retransmission(
                DEFAULT_MTU,
                SegmentedParams::new(),
                ErtmParams::new(),
            ),
        )
    }

    fn with_options(srm: bool, control_params: L2capChannelParams) -> Self {
        Self::with_params(srm, control_params, control_params)
    }

    /// Creates a harness whose browsing channel runs over ERTM.
    fn with_ertm_browsing() -> Self {
        Self::with_all_params(
            true,
            L2capChannelParams::basic(DEFAULT_MTU),
            L2capChannelParams::basic(DEFAULT_MTU),
            L2capChannelParams::enhanced_retransmission(
                DEFAULT_MTU,
                SegmentedParams {
                    fcs: false,
                    ..SegmentedParams::new()
                },
                ErtmParams::new(),
            ),
        )
    }

    fn with_params(
        srm: bool,
        controller_params: L2capChannelParams,
        target_params: L2capChannelParams,
    ) -> Self {
        let browsing_params = L2capChannelParams::basic(DEFAULT_MTU);
        Self::with_all_params(srm, controller_params, target_params, browsing_params)
    }

    fn with_all_params(
        srm: bool,
        controller_params: L2capChannelParams,
        target_params: L2capChannelParams,
        browsing_params: L2capChannelParams,
    ) -> Self {
        let target_config = HostConfig {
            sdp: SdpConfig {
                services: TARGET_DATABASE,
                ..SdpConfig::default()
            },
            ..HostConfig::default()
        };

        let mut pair = Pair::with_configs(1024, HostConfig::default(), target_config);
        // The target accepts whichever modes its `control_params` allow; the
        // accept path uses the facade's parameters.
        pair.b
            .register_psm(
                bt_classic_core::Psm::new(CONTROL_PSM).unwrap(),
                PsmPolicy::manual(672).with_accept_modes(target_params.accept_modes),
            )
            .unwrap();
        pair.b
            .register_psm(
                bt_classic_core::Psm::new(BROWSING_PSM).unwrap(),
                PsmPolicy::manual(672),
            )
            .unwrap();
        pair.b
            .register_psm(
                bt_classic_core::Psm::new(COVER_ART_PSM).unwrap(),
                PsmPolicy::manual(672),
            )
            .unwrap();

        let target_image = (0..700).map(|index| (index % 251) as u8).collect();
        let now = pair.now;
        let handle = pair.handle;
        let mut controller = AvrcpController::new(AvrcpConfig {
            control_params: controller_params,
            browsing_params,
            ..AvrcpConfig::default()
        })
        .unwrap();
        let mut target = AvrcpTarget::new(AvrcpConfig {
            control_params: target_params,
            browsing_params,
            target: TargetConfig {
                metadata: bt_classic_avrcp::MetadataConfig {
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
                default_cover_art: COVER_ART_HANDLE.as_bytes(),
                ..TargetConfig::DEFAULT
            },
            ..AvrcpConfig::default()
        })
        .unwrap();

        let link_b = Event::Connected {
            handle,
            addr: PEER_B,
            role: Role::Central,
            encryption: Default::default(),
        };
        let link_a = Event::Connected {
            handle,
            addr: PEER_A,
            role: Role::Central,
            encryption: Default::default(),
        };
        controller.handle_core_event(now, &link_b).unwrap();
        target.handle_core_event(now, &link_a).unwrap();

        let cover_config = AvrcpCoverArtConfig {
            srm,
            ..AvrcpCoverArtConfig::DEFAULT
        };
        let mut controller_cover = AvrcpCoverArt::new(AvrcpRole::Controller, cover_config).unwrap();
        let mut target_cover = AvrcpCoverArt::new(AvrcpRole::Target, cover_config).unwrap();
        controller_cover.handle_core_event(now, &link_b).unwrap();
        target_cover.handle_core_event(now, &link_a).unwrap();
        target_cover.listen(now).unwrap();

        target.listen(now).unwrap();
        controller.connect(now, PEER_B).unwrap();

        let mut harness = Self {
            pair,
            controller,
            target,
            controller_cover,
            target_cover,
            controller_seen: Vec::new(),
            target_seen: Vec::new(),
            pending_a: PendingActions::new(),
            pending_b: PendingActions::new(),
            target_image,
            target_image_offset: 0,
            cover_art_properties: Vec::new(),
            cover_art_image: Vec::new(),
            cover_art_thumbnail: Vec::new(),
        };
        harness.drive(256);
        harness
    }

    fn drive(&mut self, rounds: usize) {
        for _ in 0..rounds {
            self.apply_actions();
            self.forward();
            self.pair.pump();
            self.collect_events();
        }
    }

    fn apply_actions(&mut self) {
        let now = self.pair.now;

        let Self {
            pair,
            pending_a,
            pending_b,
            ..
        } = self;
        drive(&mut self.controller, &mut pair.a, now, pending_a).expect("Controller actions");
        drive(&mut self.target, &mut pair.b, now, pending_b).expect("Target actions");
        drive(&mut self.controller_cover, &mut pair.a, now, pending_a)
            .expect("cover-art controller actions");
        drive(&mut self.target_cover, &mut pair.b, now, pending_b)
            .expect("cover-art target actions");
    }

    fn forward(&mut self) {
        let now = self.pair.now;
        for event in drain_core(&mut self.pair.a) {
            if let Some(input) = shared_avrcp::input(&event) {
                let _ = self.controller.handle_core_event(now, &input);
                let _ = self.controller_cover.handle_core_event(now, &input);
            }
        }
        for event in drain_core(&mut self.pair.b) {
            if let Some(input) = shared_avrcp::input(&event) {
                let _ = self.target.handle_core_event(now, &input);
                let _ = self.target_cover.handle_core_event(now, &input);
            }
        }
    }

    fn collect_events(&mut self) {
        while let Some(event) = self.controller.poll_event() {
            self.controller_seen.push(seen(event));
        }
        while let Some(event) = self.controller_cover.poll_event() {
            let event = seen_cover_art(event);
            if let Seen::CoverArtData { kind, data, .. } = &event {
                match kind {
                    CoverArtKind::Properties => self.cover_art_properties.extend_from_slice(data),
                    CoverArtKind::Image => self.cover_art_image.extend_from_slice(data),
                    CoverArtKind::Thumbnail => self.cover_art_thumbnail.extend_from_slice(data),
                }
            }
            self.controller_seen.push(event);
        }

        while let Some(event) = self.target.poll_event() {
            self.target_seen.push(seen(event));
        }
        let mut target_events = Vec::new();
        while let Some(event) = self.target_cover.poll_event() {
            target_events.push(seen_cover_art(event));
        }
        for event in &target_events {
            match event {
                Seen::CoverArtRequest {
                    kind: Some(kind),
                    srm,
                    ..
                } => {
                    if *kind == CoverArtKind::Image {
                        self.target_image_offset = 0;
                    }
                    self.answer_cover_art(*kind, *srm);
                }
                Seen::CoverArtContinue(kind) => self.answer_cover_art(*kind, false),
                _ => {}
            }
        }
        self.target_seen.extend(target_events);
    }

    fn answer_cover_art(&mut self, kind: CoverArtKind, srm: bool) {
        let now = self.pair.now;
        match kind {
            CoverArtKind::Properties => self
                .target_cover
                .respond_cover_art(now, kind, PROPERTIES.len() as u32, PROPERTIES, true)
                .unwrap(),
            CoverArtKind::Thumbnail => self
                .target_cover
                .respond_cover_art(now, kind, THUMBNAIL.len() as u32, THUMBNAIL, true)
                .unwrap(),
            CoverArtKind::Image => {
                if srm {
                    while self.target_image_offset < self.target_image.len() {
                        self.send_image_chunk();
                    }
                } else {
                    self.send_image_chunk();
                }
            }
        }
    }

    fn send_image_chunk(&mut self) {
        let now = self.pair.now;
        let remaining = self.target_image.len() - self.target_image_offset;
        let length = remaining.min(IMAGE_CHUNK);
        let end = length == remaining;
        let chunk: Vec<u8> =
            self.target_image[self.target_image_offset..self.target_image_offset + length].to_vec();
        self.target_image_offset += length;
        self.target_cover
            .respond_cover_art(
                now,
                CoverArtKind::Image,
                self.target_image.len() as u32,
                &chunk,
                end,
            )
            .unwrap();
    }

    fn control_cid(&self) -> ChannelId {
        self.pair
            .b
            .l2cap_channels()
            .find(|channel| channel.psm == CONTROL_PSM)
            .expect("control channel")
            .local_cid
    }
}

/// Builds an AVCTP single packet carrying an AV/C vendor-dependent frame.
///
/// `response` selects the AVCTP command/response bit; `ctype` is the AV/C
/// command type nibble.
fn vendor_frame(transaction: u8, response: bool, ctype: u8, pdu: u8, params: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(3 + 10 + params.len());
    frame.push((transaction << 4) | if response { 0x02 } else { 0x00 });
    frame.extend_from_slice(&0x110eu16.to_be_bytes());
    frame.push(ctype);
    frame.push(0x48); // PANEL subunit, ID 0
    frame.push(0x00); // vendor-dependent opcode
    frame.extend_from_slice(&[0x00, 0x19, 0x58]);
    frame.push(pdu);
    frame.push(0x00); // reserved
    frame.extend_from_slice(&(params.len() as u16).to_be_bytes());
    frame.extend_from_slice(params);
    frame
}

#[test]
fn controller_discovers_and_opens_both_channels() {
    let harness = Harness::new();

    assert!(harness.controller.is_connected());
    assert!(harness.controller.is_browsing());
    assert!(harness.target.is_connected());
    assert!(harness.target.is_browsing());
    assert_eq!(harness.controller.state(), AvrcpState::Browsing);
    assert_eq!(harness.target.state(), AvrcpState::Browsing);
    assert_eq!(
        harness.controller.peer_features(),
        u32::from(TARGET_FEATURES)
    );
    assert!(
        harness
            .controller_seen
            .iter()
            .any(|event| matches!(event, Seen::Connected))
    );
    assert!(
        harness
            .controller_seen
            .iter()
            .any(|event| matches!(event, Seen::BrowsingConnected))
    );
}

#[test]
fn control_channel_can_run_over_ertm() {
    let mut harness = Harness::with_control_params(L2capChannelParams::enhanced_retransmission(
        DEFAULT_MTU,
        SegmentedParams::new(),
        ErtmParams::new(),
    ));

    assert!(harness.controller.is_connected());
    let control = harness
        .pair
        .a
        .l2cap_channels()
        .find(|channel| channel.psm == CONTROL_PSM)
        .expect("control channel");
    assert_eq!(control.mode, L2capMode::EnhancedRetransmission);
    assert_eq!(control.state, ChannelState::Open);

    let now = harness.pair.now;
    harness.controller.get_play_status(now).unwrap();
    harness.drive(64);
    assert!(
        harness
            .controller_seen
            .iter()
            .any(|event| matches!(event, Seen::PlayStatus(PlayStatus::Playing))),
        "no play status over ERTM: {:?}",
        harness.controller_seen
    );
}

#[test]
fn control_channel_follows_an_ertm_request() {
    let mut harness = Harness::with_control_following_ertm();

    assert!(harness.controller.is_connected());
    let control = harness
        .pair
        .a
        .l2cap_channels()
        .find(|channel| channel.psm == CONTROL_PSM)
        .expect("control channel");
    assert_eq!(control.mode, L2capMode::EnhancedRetransmission);
    assert_eq!(control.state, ChannelState::Open);

    let now = harness.pair.now;
    harness.controller.get_play_status(now).unwrap();
    harness.drive(64);
    assert!(
        harness
            .controller_seen
            .iter()
            .any(|event| matches!(event, Seen::PlayStatus(PlayStatus::Playing))),
        "no play status over the adopted ERTM channel: {:?}",
        harness.controller_seen
    );
}

#[test]
fn control_channel_falls_back_to_basic() {
    let mut harness = Harness::with_control_fallback();

    assert!(
        harness.controller.is_connected(),
        "controller did not fall back: {:?}",
        harness.controller_seen
    );
    let control = harness
        .pair
        .a
        .l2cap_channels()
        .find(|channel| channel.psm == CONTROL_PSM)
        .expect("control channel");
    assert_eq!(control.mode, L2capMode::Basic);
    assert_eq!(control.state, ChannelState::Open);

    let now = harness.pair.now;
    harness.controller.get_play_status(now).unwrap();
    harness.drive(64);
    assert!(
        harness
            .controller_seen
            .iter()
            .any(|event| matches!(event, Seen::PlayStatus(PlayStatus::Playing))),
        "no play status after the fallback: {:?}",
        harness.controller_seen
    );
}

#[test]
fn control_commands_round_trip() {
    let mut harness = Harness::new();
    let now = harness.pair.now;

    harness.controller.get_play_status(now).unwrap();
    harness.drive(64);
    assert!(
        harness
            .controller_seen
            .iter()
            .any(|event| matches!(event, Seen::PlayStatus(PlayStatus::Playing)))
    );

    harness.controller.set_absolute_volume(now, 0x55).unwrap();
    harness.drive(64);
    assert!(
        harness
            .controller_seen
            .iter()
            .any(|event| matches!(event, Seen::Volume(0x55)))
    );
    assert!(
        harness
            .target_seen
            .iter()
            .any(|event| matches!(event, Seen::Volume(0x55)))
    );
    assert_eq!(harness.target.target().volume, 0x55);

    harness
        .controller
        .get_element_attributes(now, 0, &[MEDIA_ATTRIBUTE_TITLE, MEDIA_ATTRIBUTE_ARTIST])
        .unwrap();
    harness.drive(64);
    let metadata = harness
        .controller_seen
        .iter()
        .find_map(|event| match event {
            Seen::Metadata(data) => Some(data),
            _ => None,
        })
        .expect("metadata event");
    let attributes = ElementAttributes::parse(metadata).unwrap();
    let collected: Vec<_> = attributes.collect();
    assert!(
        collected.iter().any(|attribute| {
            attribute.id == MEDIA_ATTRIBUTE_TITLE && attribute.value == b"Title"
        })
    );
    assert!(collected.iter().any(|attribute| {
        attribute.id == MEDIA_ATTRIBUTE_ARTIST && attribute.value == b"Artist"
    }));

    harness
        .controller
        .get_capabilities(now, bt_classic_avrcp::CapabilityId::Events)
        .unwrap();
    harness.drive(64);
    assert!(harness.controller_seen.iter().any(|event| {
        matches!(event, Seen::Capabilities { capability, data } if *capability == 0x03 && data.contains(&1))
    }));

    harness.controller.unit_info(now).unwrap();
    harness.drive(64);
    assert!(harness.controller_seen.iter().any(|event| {
        matches!(
            event,
            Seen::UnitInfo {
                unit_type: 0x09,
                company_id: 0x1958,
            }
        )
    }));

    harness.controller.subunit_info(now).unwrap();
    harness.drive(64);
    assert!(
        harness
            .controller_seen
            .iter()
            .any(|event| matches!(event, Seen::SubunitInfo { page: 0 }))
    );
}

#[test]
fn notifications_are_delivered_after_registration() {
    let mut harness = Harness::new();
    let now = harness.pair.now;

    harness
        .controller
        .register_notification(now, NotificationEvent::PlaybackStatusChanged, 0)
        .unwrap();
    harness.drive(64);
    assert!(harness.controller_seen.iter().any(|event| matches!(
        event,
        Seen::Notification(NotificationEvent::PlaybackStatusChanged)
    )));

    let count = harness
        .controller_seen
        .iter()
        .filter(|event| {
            matches!(
                event,
                Seen::Notification(NotificationEvent::PlaybackStatusChanged)
            )
        })
        .count();

    harness
        .target
        .notify_playback_status(now, PlayStatus::Paused)
        .unwrap();
    harness.drive(64);
    let updated = harness
        .controller_seen
        .iter()
        .filter(|event| {
            matches!(
                event,
                Seen::Notification(NotificationEvent::PlaybackStatusChanged)
            )
        })
        .count();
    assert!(updated > count);
}

#[test]
fn repeated_notifications_do_not_exhaust_transactions() {
    // A target sends CHANGED for every notification update, and the controller
    // must re-register. Neither side may keep the completed registration, or a
    // long-lived session runs out of transaction and registration slots.
    let mut harness = Harness::new();
    let now = harness.pair.now;
    for index in 0..12u8 {
        harness
            .controller
            .register_notification(now, NotificationEvent::PlaybackStatusChanged, 0)
            .unwrap();
        harness.drive(64);
        let status = if index % 2 == 0 {
            PlayStatus::Paused
        } else {
            PlayStatus::Playing
        };
        harness.target.notify_playback_status(now, status).unwrap();
        harness.drive(64);
    }
    assert_eq!(harness.controller.protocol_errors(), 0);
    let notifications = harness
        .controller_seen
        .iter()
        .filter(|event| {
            matches!(
                event,
                Seen::Notification(NotificationEvent::PlaybackStatusChanged)
            )
        })
        .count();
    assert_eq!(notifications, 24, "every interim and update is delivered");
}

#[test]
fn notification_update_with_a_fresh_label_is_delivered() {
    // Some targets send the CHANGED response with a different transaction label
    // than the registration. Zephyr matches notifications by event, so accept
    // the update as long as a registration for that event is outstanding.
    let mut harness = Harness::new();
    let now = harness.pair.now;
    harness
        .controller
        .register_notification(now, NotificationEvent::PlaybackStatusChanged, 0)
        .unwrap();
    let action = harness.controller.poll_action().expect("registration");
    let (cid, registered) = match action {
        L2capAction::Send { cid, data } => (cid, data[0] >> 4),
        other => panic!("unexpected action {other:?}"),
    };
    let fresh = (registered + 1) & 0x0f;
    let frame = vendor_frame(fresh, true, 0x0d, 0x31, &[0x01, 0x02]);
    harness
        .controller
        .handle_core_event(
            now,
            &Event::L2capData {
                handle: harness.pair.handle,
                cid,
                data: &frame,
            },
        )
        .unwrap();
    harness.collect_events();

    assert!(harness.controller_seen.iter().any(|event| matches!(
        event,
        Seen::Notification(NotificationEvent::PlaybackStatusChanged)
    )));
    assert!(harness.controller.next_deadline().is_none());
}

#[test]
fn browsing_commands_round_trip() {
    let mut harness = Harness::new();
    let now = harness.pair.now;

    harness.controller.set_browsed_player(now, 1).unwrap();
    harness.drive(64);
    assert!(harness.controller_seen.iter().any(|event| {
        matches!(
            event,
            Seen::BrowsingResponse {
                pdu: PDU_SET_BROWSED_PLAYER,
                status: AvrcpStatus::Success,
                uid_counter: 7,
                ..
            }
        )
    }));

    harness
        .controller
        .get_total_number_of_items(now, SCOPE_MEDIA_PLAYER)
        .unwrap();
    harness.drive(64);
    assert!(harness.controller_seen.iter().any(|event| {
        matches!(
            event,
            Seen::BrowsingResponse {
                pdu: PDU_GET_TOTAL_NUMBER_OF_ITEMS,
                status: AvrcpStatus::Success,
                uid_counter: 7,
                item_count: 3,
            }
        )
    }));

    harness
        .controller
        .get_folder_items(now, SCOPE_MEDIA_PLAYER, 0, 3, &[])
        .unwrap();
    harness.drive(64);
    assert!(harness.controller_seen.iter().any(|event| {
        matches!(
            event,
            Seen::BrowsingResponse {
                pdu: bt_classic_avrcp::pdu::PDU_GET_FOLDER_ITEMS,
                status: AvrcpStatus::Success,
                uid_counter: 7,
                item_count: 0,
            }
        )
    }));
}

#[test]
fn a_busy_browsing_channel_does_not_hold_back_the_control_channel() {
    let mut harness = Harness::with_ertm_browsing();
    let (now, handle) = (harness.pair.now, harness.pair.handle);
    let control = harness.control_cid().raw().to_le_bytes();
    let browsing = harness
        .pair
        .a
        .l2cap_channels()
        .find(|channel| channel.psm == BROWSING_PSM)
        .expect("browsing channel");
    assert_eq!(browsing.mode, L2capMode::EnhancedRetransmission);

    // The target has no room for browsing commands (receiver not ready).
    let not_ready = l2cap_pdu(browsing.local_cid.raw(), &[0x09, 0x00]);
    harness
        .pair
        .a
        .handle_acl_data(now, handle, PbFlag::FirstFlushable, &not_ready)
        .unwrap();
    let controller = &mut harness.controller;
    controller.set_browsed_player(now, 1).unwrap();
    controller
        .get_total_number_of_items(now, SCOPE_MEDIA_PLAYER)
        .unwrap();
    let pending = &mut harness.pending_a;
    drive(controller, &mut harness.pair.a, now, pending).unwrap();
    assert!(harness.pair.poll_pdu(true).is_none());

    controller
        .passthrough(now, PassthroughOperation::Pause, true)
        .unwrap();
    drive(controller, &mut harness.pair.a, now, pending).unwrap();
    let (.., pause) = harness.pair.poll_pdu(true).expect("pause command");
    assert_eq!(pause[2..4], control);

    controller.disconnect(now).unwrap();
    harness.drive(64);
    assert_eq!(harness.controller.state(), AvrcpState::Idle);
    assert_eq!(harness.target.state(), AvrcpState::Idle);
}

#[test]
fn a_busy_browsing_channel_does_not_hold_back_the_answer_to_a_key() {
    let mut harness = Harness::with_ertm_browsing();
    let (now, handle) = (harness.pair.now, harness.pair.handle);
    let browsing = harness
        .pair
        .b
        .l2cap_channels()
        .find(|channel| channel.psm == BROWSING_PSM)
        .expect("browsing channel");

    // The controller has no room for the answers to its browsing commands.
    let not_ready = l2cap_pdu(browsing.local_cid.raw(), &[0x09, 0x00]);
    harness
        .pair
        .b
        .handle_acl_data(now, handle, PbFlag::FirstFlushable, &not_ready)
        .unwrap();
    let controller = &mut harness.controller;
    controller.set_browsed_player(now, 1).unwrap();
    controller
        .get_total_number_of_items(now, SCOPE_MEDIA_PLAYER)
        .unwrap();
    harness.drive(64);

    harness
        .controller
        .passthrough(now, PassthroughOperation::Pause, true)
        .unwrap();
    harness.drive(64);
    assert!(harness.controller_seen.iter().any(|event| matches!(
        event,
        Seen::Passthrough {
            operation: PassthroughOperation::Pause,
            pressed: true,
        }
    )));
}

#[test]
fn passthrough_reaches_the_target() {
    let mut harness = Harness::new();
    let now = harness.pair.now;

    harness
        .controller
        .passthrough(now, PassthroughOperation::Play, true)
        .unwrap();
    harness.drive(64);

    assert!(harness.target_seen.iter().any(|event| {
        matches!(
            event,
            Seen::Passthrough {
                operation: PassthroughOperation::Play,
                pressed: true,
            }
        )
    }));
    assert!(harness.controller_seen.iter().any(|event| {
        matches!(
            event,
            Seen::Passthrough {
                operation: PassthroughOperation::Play,
                pressed: true,
            }
        )
    }));
}

#[test]
fn transaction_timeout_is_reported() {
    let mut harness = Harness::new();
    let now = harness.pair.now;

    harness.controller.get_play_status(now).unwrap();
    harness.apply_actions();
    let deadline = harness.controller.next_deadline().expect("deadline");
    harness
        .controller
        .handle_timeout(deadline.wrapping_add(bt_core::Duration::from_micros(1)));
    harness.collect_events();
    assert!(
        harness
            .controller_seen
            .iter()
            .any(|event| matches!(event, Seen::Error(bt_classic_avrcp::Error::Timeout)))
    );
}

#[test]
fn malformed_input_does_not_panic() {
    let mut harness = Harness::new();
    let now = harness.pair.now;
    let handle = harness.pair.handle;
    let cid = harness.control_cid();

    harness
        .target
        .handle_core_event(
            now,
            &Event::L2capData {
                handle,
                cid,
                data: &[0x00],
            },
        )
        .unwrap();
    harness.collect_events();

    assert!(harness.target.protocol_errors() >= 1);
    assert!(
        harness
            .target_seen
            .iter()
            .any(|event| matches!(event, Seen::Error(bt_classic_avrcp::Error::Avctp(_))))
    );
}

#[test]
fn target_accepts_register_notification_without_interval() {
    // The playback interval is only meaningful for the playback-position
    // event. Some controllers omit it entirely and send the event identifier
    // alone; BTstack's target accepts that shape, so this target must too.
    let mut harness = Harness::new();
    let now = harness.pair.now;
    let handle = harness.pair.handle;
    let cid = harness.control_cid();
    let frame = vendor_frame(3, false, 0x03, 0x31, &[0x01]);

    harness
        .target
        .handle_core_event(
            now,
            &Event::L2capData {
                handle,
                cid,
                data: &frame,
            },
        )
        .unwrap();

    let action = harness.target.poll_action().expect("register response");
    let data = match action {
        L2capAction::Send { data, .. } => data.to_vec(),
        other => panic!("unexpected action {other:?}"),
    };
    // AVCTP single header (3) + AV/C header up to the PDU parameters (10).
    assert_eq!(data[3], 0x0f, "expected an INTERIM response");
    assert_eq!(data[9], 0x31, "expected RegisterNotification");
    assert_eq!(data[13], 0x01, "expected the event identifier echoed");
}

#[test]
fn controller_clamps_a_capability_count_that_overstates_the_payload() {
    // BTstack's controller reads as many capability entries as the payload
    // holds. A target that publishes a wrong count must not fail the whole
    // transaction.
    let mut harness = Harness::new();
    let now = harness.pair.now;
    harness
        .controller
        .get_capabilities(now, bt_classic_avrcp::pdu::CapabilityId::Events)
        .unwrap();
    let action = harness.controller.poll_action().expect("capability query");
    let (cid, transaction) = match action {
        L2capAction::Send { cid, data } => (cid, data[0] >> 4),
        other => panic!("unexpected action {other:?}"),
    };

    // Event capability with a count of three but only two event identifiers.
    let frame = vendor_frame(transaction, true, 0x09, 0x10, &[0x03, 0x03, 0x01, 0x02]);
    harness
        .controller
        .handle_core_event(
            now,
            &Event::L2capData {
                handle: harness.pair.handle,
                cid,
                data: &frame,
            },
        )
        .unwrap();
    harness.collect_events();

    assert!(harness.controller_seen.iter().any(|event| matches!(
        event,
        Seen::Capabilities {
            capability: 0x03,
            data,
        } if data == &[0x01, 0x02]
    )));
    assert_eq!(harness.controller.protocol_errors(), 0);
}

#[test]
fn malformed_response_does_not_wedge_the_transaction() {
    // A malformed vendor response must be reported as a protocol error and
    // release the transaction instead of leaving it to time out.
    let mut harness = Harness::new();
    let now = harness.pair.now;
    harness.controller.get_play_status(now).unwrap();
    let action = harness.controller.poll_action().expect("play status query");
    let (cid, transaction) = match action {
        L2capAction::Send { cid, data } => (cid, data[0] >> 4),
        other => panic!("unexpected action {other:?}"),
    };
    assert!(harness.controller.next_deadline().is_some());

    // A GetPlayStatus response without the mandatory status octet.
    let frame = vendor_frame(transaction, true, 0x09, 0x30, &[0, 0, 0, 0, 0, 0, 0, 0]);
    harness
        .controller
        .handle_core_event(
            now,
            &Event::L2capData {
                handle: harness.pair.handle,
                cid,
                data: &frame,
            },
        )
        .unwrap();
    harness.collect_events();

    assert_eq!(harness.controller.protocol_errors(), 1);
    assert!(
        harness
            .controller_seen
            .iter()
            .any(|event| matches!(event, Seen::Error(bt_classic_avrcp::Error::Pdu(_))))
    );
    assert!(harness.controller.next_deadline().is_none());
}

#[test]
fn disconnect_closes_both_roles() {
    let mut harness = Harness::new();
    let now = harness.pair.now;

    harness.controller.disconnect(now).unwrap();
    harness.drive(64);

    assert_eq!(harness.controller.state(), AvrcpState::Idle);
    assert_eq!(harness.target.state(), AvrcpState::Idle);
    assert!(!harness.controller.is_connected());
    assert!(!harness.target.is_connected());
    assert!(
        harness
            .controller_seen
            .iter()
            .any(|event| matches!(event, Seen::Disconnected))
    );
    assert!(
        harness
            .target_seen
            .iter()
            .any(|event| matches!(event, Seen::Disconnected))
    );
}

#[test]
fn default_cover_art_handle_is_reported() {
    let mut harness = Harness::new();
    let now = harness.pair.now;

    harness
        .controller
        .get_element_attributes(now, 0, &[MEDIA_ATTRIBUTE_DEFAULT_COVER_ART])
        .unwrap();
    harness.drive(64);

    let metadata = harness
        .controller_seen
        .iter()
        .find_map(|event| match event {
            Seen::Metadata(bytes) => Some(bytes.clone()),
            _ => None,
        })
        .expect("metadata response");
    let attributes = ElementAttributes::parse(&metadata).unwrap();
    let cover_art = attributes
        .into_iter()
        .find(|attribute| attribute.id == MEDIA_ATTRIBUTE_DEFAULT_COVER_ART)
        .expect("default cover art attribute");
    assert_eq!(cover_art.value, COVER_ART_HANDLE.as_bytes());
}

#[test]
fn controller_fetches_cover_art_from_the_target() {
    let mut harness = Harness::new();
    let now = harness.pair.now;

    harness.controller_cover.connect(now, None).unwrap();
    harness.drive(1024);

    assert!(harness.controller_cover.is_connected());
    assert!(harness.target_cover.is_connected());
    assert!(
        harness
            .controller_seen
            .iter()
            .any(|event| matches!(event, Seen::CoverArtConnected))
    );
    assert!(
        harness
            .target_seen
            .iter()
            .any(|event| matches!(event, Seen::CoverArtConnected))
    );

    let handle = ImageHandle::new(COVER_ART_HANDLE).unwrap();

    harness
        .controller_cover
        .get_cover_art_properties(now, handle)
        .unwrap();
    harness.drive(512);

    assert!(harness.target_seen.iter().any(|event| matches!(
        event,
        Seen::CoverArtRequest {
            kind: Some(CoverArtKind::Properties),
            image_handle: Some(requested),
            ..
        } if *requested == handle
    )));
    assert_eq!(harness.cover_art_properties, PROPERTIES);
    let properties = ImageProperties::parse(&harness.cover_art_properties).unwrap();
    assert_eq!(properties.handle.unwrap().as_str(), COVER_ART_HANDLE);
    assert_eq!(properties.size, Some(700));
    assert!(harness.controller_seen.iter().any(|event| matches!(
        event,
        Seen::CoverArtComplete {
            kind: Some(CoverArtKind::Properties),
            response: ResponseCode::Success,
        }
    )));

    harness
        .controller_cover
        .get_cover_art_image(now, handle, None)
        .unwrap();
    harness.drive(2048);

    assert_eq!(harness.cover_art_image, harness.target_image);
    assert!(harness.controller_seen.iter().any(|event| matches!(
        event,
        Seen::CoverArtResponse {
            kind: Some(CoverArtKind::Image),
            response: ResponseCode::Continue,
            length: Some(700),
        }
    )));
    assert!(harness.controller_seen.iter().any(|event| matches!(
        event,
        Seen::CoverArtData {
            kind: CoverArtKind::Image,
            end: true,
            ..
        }
    )));
    let chunks = harness
        .controller_seen
        .iter()
        .filter(|event| {
            matches!(
                event,
                Seen::CoverArtData {
                    kind: CoverArtKind::Image,
                    ..
                }
            )
        })
        .count();
    assert_eq!(chunks, 3);
    assert!(harness.controller_seen.iter().any(|event| matches!(
        event,
        Seen::CoverArtComplete {
            kind: Some(CoverArtKind::Image),
            response: ResponseCode::Success,
        }
    )));

    harness
        .controller_cover
        .get_cover_art_thumbnail(now, handle)
        .unwrap();
    harness.drive(512);

    assert_eq!(harness.cover_art_thumbnail, THUMBNAIL);
    assert!(harness.controller_seen.iter().any(|event| matches!(
        event,
        Seen::CoverArtComplete {
            kind: Some(CoverArtKind::Thumbnail),
            response: ResponseCode::Success,
        }
    )));
}

#[test]
fn cover_art_disconnects_independently() {
    let mut harness = Harness::new();
    let now = harness.pair.now;

    harness.controller_cover.connect(now, None).unwrap();
    harness.drive(1024);
    assert!(harness.controller_cover.is_connected());

    harness.controller_cover.disconnect(now).unwrap();
    harness.drive(256);

    assert!(!harness.controller_cover.is_connected());
    assert!(!harness.target_cover.is_connected());
    assert!(
        harness
            .controller_seen
            .iter()
            .any(|event| matches!(event, Seen::CoverArtDisconnected))
    );
    assert!(
        harness
            .target_seen
            .iter()
            .any(|event| matches!(event, Seen::CoverArtDisconnected))
    );
    assert!(harness.controller.is_connected());
    assert!(harness.target.is_connected());
}

#[test]
fn cover_art_falls_back_to_get_continuation_without_srm() {
    let mut harness = Harness::with_srm(false);
    let now = harness.pair.now;

    harness.controller_cover.connect(now, None).unwrap();
    harness.drive(1024);
    assert!(harness.controller_cover.is_connected());

    let handle = ImageHandle::new(COVER_ART_HANDLE).unwrap();
    harness
        .controller_cover
        .get_cover_art_image(now, handle, None)
        .unwrap();
    harness.drive(2048);

    assert_eq!(harness.cover_art_image, harness.target_image);
    assert!(
        harness
            .target_seen
            .iter()
            .any(|event| matches!(event, Seen::CoverArtContinue(CoverArtKind::Image)))
    );
}

#[test]
fn cover_art_facade_checks_its_role() {
    let now = Instant::from_micros(0);
    let mut target: AvrcpCoverArt =
        AvrcpCoverArt::new(AvrcpRole::Target, AvrcpCoverArtConfig::DEFAULT).unwrap();
    assert_eq!(
        target.get_cover_art_properties(now, ImageHandle::new(COVER_ART_HANDLE).unwrap()),
        Err(bt_classic_avrcp::Error::UnexpectedState)
    );

    let mut controller: AvrcpCoverArt =
        AvrcpCoverArt::new(AvrcpRole::Controller, AvrcpCoverArtConfig::DEFAULT).unwrap();
    assert_eq!(
        controller.respond_cover_art(now, CoverArtKind::Properties, 0, &[], true),
        Err(bt_classic_avrcp::Error::UnexpectedState)
    );
}
