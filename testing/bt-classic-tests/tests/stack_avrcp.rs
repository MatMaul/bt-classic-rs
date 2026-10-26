//! Two-stack AVRCP tests: SDP discovery, AVCTP control, notifications,
//! absolute volume, metadata, browsing, timeouts, malformed input, and
//! teardown.

mod support;

use bt_classic_avrcp::{
    AvrcpConfig, AvrcpController, AvrcpEvent, AvrcpInput, AvrcpState, AvrcpStatus, AvrcpTarget,
    CoverArtConfig, CoverArtKind, ElementAttributes, ImageHandle, NotificationEvent,
    PassthroughOperation, PlayStatus, TargetConfig, avrcp_target_record,
    pdu::{
        MEDIA_ATTRIBUTE_ARTIST, MEDIA_ATTRIBUTE_DEFAULT_COVER_ART, MEDIA_ATTRIBUTE_TITLE,
        PDU_GET_TOTAL_NUMBER_OF_ITEMS, PDU_SET_BROWSED_PLAYER, SCOPE_MEDIA_PLAYER,
    },
};
use bt_classic_core::{
    ChannelId, ChannelState, DEFAULT_MTU, ErtmParams, Instant, L2capChannelParams, L2capMode,
    L2capModeMask, PsmPolicy, SdpConfig, ServiceRecord, StackConfig,
};
use bt_classic_obex::{ImageProperties, ResponseCode, bip_imaging_responder_record};
use bt_classic_tests::support::{avrcp as shared_avrcp, pending::PendingL2cap, record::drain_core};
use support::stack::{PEER_A, PEER_B, Pair};

const CONTROL_PSM: u16 = 0x0017;
const BROWSING_PSM: u16 = 0x001b;
const COVER_ART_PSM: u16 = 0x1001;
const TARGET_FEATURES: u16 = 0x0171;
const COVER_ART_HANDLE: &str = "1234567";
const IMAGE_CHUNK: usize = 256;
const THUMBNAIL: &[u8] = b"\xff\xd8linked-thumbnail\xff\xd9";
const PROPERTIES: &[u8] = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<image-properties version=\"1.0\">\n<handle>1234567</handle>\n<name>cover.jpg</name>\n<format>JPEG</format>\n<size>700</size>\n<width>300</width>\n<height>300</height>\n<bits-per-pixel>24</bits-per-pixel>\n<encoding>JPEG</encoding>\n</image-properties>";

static AVRCP_RECORDS: [ServiceRecord; 1] =
    *avrcp_target_record!(TARGET_FEATURES, bt_classic_avrcp::sdp::AVRCP_VERSION_1_6);
static BIP_RECORDS: [ServiceRecord; 1] = *bip_imaging_responder_record!(COVER_ART_PSM);
static TARGET_RECORDS: [ServiceRecord; 2] = [AVRCP_RECORDS[0], BIP_RECORDS[0]];
static TARGET_DATABASE: &[ServiceRecord] = &TARGET_RECORDS;

#[derive(Clone, Debug)]
enum Seen {
    Connected,
    BrowsingConnected,
    BrowsingDisconnected,
    Passthrough {
        operation: PassthroughOperation,
        pressed: bool,
    },
    Notification(NotificationEvent),
    Volume(u8),
    Metadata(Vec<u8>),
    PlayStatus(PlayStatus),
    Capabilities {
        capability: u8,
        data: Vec<u8>,
    },
    UnitInfo {
        unit_type: u8,
        company_id: u32,
    },
    SubunitInfo {
        page: u8,
    },
    BrowsingResponse {
        pdu: u8,
        status: AvrcpStatus,
        uid_counter: u16,
        item_count: u32,
    },
    CoverArtConnected,
    CoverArtRequest {
        kind: Option<CoverArtKind>,
        image_handle: Option<ImageHandle>,
        srm: bool,
    },
    CoverArtContinue(CoverArtKind),
    CoverArtData {
        kind: CoverArtKind,
        data: Vec<u8>,
        end: bool,
    },
    CoverArtComplete {
        kind: Option<CoverArtKind>,
        response: ResponseCode,
    },
    CoverArtResponse {
        kind: Option<CoverArtKind>,
        response: ResponseCode,
        length: Option<u32>,
    },
    CoverArtDisconnected,
    Disconnected,
    Error(bt_classic_avrcp::Error),
}

fn seen(event: AvrcpEvent<'_>) -> Seen {
    match event {
        AvrcpEvent::Connected { .. } => Seen::Connected,
        AvrcpEvent::BrowsingConnected { .. } => Seen::BrowsingConnected,
        AvrcpEvent::BrowsingDisconnected { .. } => Seen::BrowsingDisconnected,
        AvrcpEvent::Passthrough {
            operation, pressed, ..
        } => Seen::Passthrough { operation, pressed },
        AvrcpEvent::Notification { event, .. } => Seen::Notification(event),
        AvrcpEvent::Volume { absolute, .. } => Seen::Volume(absolute),
        AvrcpEvent::Metadata { attributes, .. } => Seen::Metadata(attributes.to_vec()),
        AvrcpEvent::PlayStatus { status, .. } => Seen::PlayStatus(status),
        AvrcpEvent::Capabilities {
            capability,
            data,
            len,
            ..
        } => Seen::Capabilities {
            capability,
            data: data[..usize::from(len)].to_vec(),
        },
        AvrcpEvent::UnitInfo {
            unit_type,
            company_id,
            ..
        } => Seen::UnitInfo {
            unit_type,
            company_id,
        },
        AvrcpEvent::SubunitInfo { page, .. } => Seen::SubunitInfo { page },
        AvrcpEvent::BrowsingResponse {
            pdu,
            status,
            uid_counter,
            item_count,
            ..
        } => Seen::BrowsingResponse {
            pdu,
            status,
            uid_counter,
            item_count,
        },
        AvrcpEvent::CoverArtConnected { .. } => Seen::CoverArtConnected,
        AvrcpEvent::CoverArtRequest {
            kind,
            image_handle,
            srm,
            ..
        } => Seen::CoverArtRequest {
            kind,
            image_handle,
            srm,
        },
        AvrcpEvent::CoverArtContinue { kind, .. } => Seen::CoverArtContinue(kind),
        AvrcpEvent::CoverArtData {
            kind, data, end, ..
        } => Seen::CoverArtData {
            kind,
            data: data.to_vec(),
            end,
        },
        AvrcpEvent::CoverArtComplete { kind, response, .. } => {
            Seen::CoverArtComplete { kind, response }
        }
        AvrcpEvent::CoverArtResponse {
            kind,
            response,
            length,
            ..
        } => Seen::CoverArtResponse {
            kind,
            response,
            length,
        },
        AvrcpEvent::CoverArtDisconnected { .. } => Seen::CoverArtDisconnected,
        AvrcpEvent::Disconnected { .. } => Seen::Disconnected,
        AvrcpEvent::SecurityRequired { .. } => {
            Seen::Error(bt_classic_avrcp::Error::InsufficientSecurity)
        }
        AvrcpEvent::DiscoveryFallback { error, .. } => Seen::Error(error),
        AvrcpEvent::Error(error) => Seen::Error(error),
    }
}

struct Harness {
    pair: Pair,
    controller: AvrcpController,
    target: AvrcpTarget,
    controller_seen: Vec<Seen>,
    target_seen: Vec<Seen>,
    pending_a: PendingL2cap,
    pending_b: PendingL2cap,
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
            L2capChannelParams::enhanced_retransmission(DEFAULT_MTU, ErtmParams::new()),
            L2capChannelParams::basic(DEFAULT_MTU).with_accept_modes(L2capModeMask::BASIC),
        )
    }

    /// Creates a harness where the controller asks for Basic mode while the
    /// target requests ERTM, mirroring a CSR-based sink.
    fn with_control_following_ertm() -> Self {
        Self::with_params(
            true,
            L2capChannelParams::basic(DEFAULT_MTU),
            L2capChannelParams::enhanced_retransmission(DEFAULT_MTU, ErtmParams::new()),
        )
    }

    fn with_options(srm: bool, control_params: L2capChannelParams) -> Self {
        Self::with_params(srm, control_params, control_params)
    }

    fn with_params(
        srm: bool,
        controller_params: L2capChannelParams,
        target_params: L2capChannelParams,
    ) -> Self {
        let target_config = StackConfig {
            sdp: SdpConfig {
                server: Some(TARGET_DATABASE),
                ..SdpConfig::default()
            },
            ..StackConfig::default()
        };

        let mut pair = Pair::with_configs(1024, StackConfig::default(), target_config);
        // The target accepts whichever modes its `control_params` allow; the
        // accept path uses the facade's parameters.
        pair.b
            .register_psm(
                CONTROL_PSM,
                PsmPolicy::manual(672).with_accept_modes(target_params.accept_modes),
            )
            .unwrap();
        pair.b
            .register_psm(BROWSING_PSM, PsmPolicy::manual(672))
            .unwrap();
        pair.b
            .register_psm(COVER_ART_PSM, PsmPolicy::manual(672))
            .unwrap();

        let target_image = (0..700).map(|index| (index % 251) as u8).collect();
        let now = pair.now;
        let handle = pair.handle;
        let mut controller = AvrcpController::new(AvrcpConfig {
            control_params: controller_params,
            cover_art: CoverArtConfig {
                enabled: true,
                srm,
                ..CoverArtConfig::DEFAULT
            },
            ..AvrcpConfig::default()
        })
        .unwrap();
        let mut target = AvrcpTarget::new(AvrcpConfig {
            control_params: target_params,
            cover_art: CoverArtConfig {
                enabled: true,
                srm,
                ..CoverArtConfig::DEFAULT
            },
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

        controller
            .handle_core_event(
                now,
                AvrcpInput::Connected {
                    handle,
                    addr: PEER_B,
                },
            )
            .unwrap();
        target
            .handle_core_event(
                now,
                AvrcpInput::Connected {
                    handle,
                    addr: PEER_A,
                },
            )
            .unwrap();
        target.listen(now).unwrap();
        controller.connect(now, PEER_B).unwrap();

        let mut harness = Self {
            pair,
            controller,
            target,
            controller_seen: Vec::new(),
            target_seen: Vec::new(),
            pending_a: PendingL2cap::default(),
            pending_b: PendingL2cap::default(),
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

        self.pending_a
            .retry(&mut self.pair.a, now)
            .expect("retry Controller actions");
        self.pending_b
            .retry(&mut self.pair.b, now)
            .expect("retry Target actions");

        while let Some(action) = self.controller.poll_action() {
            shared_avrcp::apply_action(&mut self.pair.a, now, action, &mut self.pending_a)
                .expect("apply Controller action");
        }
        while let Some(action) = self.target.poll_action() {
            shared_avrcp::apply_action(&mut self.pair.b, now, action, &mut self.pending_b)
                .expect("apply Target action");
        }
    }

    fn forward(&mut self) {
        let now = self.pair.now;
        for event in drain_core(&mut self.pair.a) {
            if let Some(input) = shared_avrcp::input(&event) {
                let _ = self.controller.handle_core_event(now, input);
            }
        }
        for event in drain_core(&mut self.pair.b) {
            if let Some(input) = shared_avrcp::input(&event) {
                let _ = self.target.handle_core_event(now, input);
            }
        }
    }

    fn collect_events(&mut self) {
        let mut controller_events = Vec::new();
        while let Some(event) = self.controller.poll_event() {
            let event = seen(event);
            if let Seen::CoverArtData { kind, data, .. } = &event {
                match kind {
                    CoverArtKind::Properties => self.cover_art_properties.extend_from_slice(data),
                    CoverArtKind::Image => self.cover_art_image.extend_from_slice(data),
                    CoverArtKind::Thumbnail => self.cover_art_thumbnail.extend_from_slice(data),
                }
            }
            controller_events.push(event);
        }
        self.controller_seen.extend(controller_events);

        let mut target_events = Vec::new();
        while let Some(event) = self.target.poll_event() {
            target_events.push(seen(event));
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
                .target
                .respond_cover_art(now, kind, PROPERTIES.len() as u32, PROPERTIES, true)
                .unwrap(),
            CoverArtKind::Thumbnail => self
                .target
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
        self.target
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
        "no play status over the followed ERTM channel: {:?}",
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
        .handle_timeout(deadline.wrapping_add(bt_classic_core::Duration::from_micros(1)));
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
            AvrcpInput::L2capData {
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

    harness.controller.connect_cover_art(now).unwrap();
    harness.drive(1024);

    assert!(harness.controller.is_cover_art_connected());
    assert!(harness.target.is_cover_art_connected());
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
        .controller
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
        .controller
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
        .controller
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

    harness.controller.connect_cover_art(now).unwrap();
    harness.drive(1024);
    assert!(harness.controller.is_cover_art_connected());

    harness.controller.disconnect_cover_art(now).unwrap();
    harness.drive(256);

    assert!(!harness.controller.is_cover_art_connected());
    assert!(!harness.target.is_cover_art_connected());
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

    harness.controller.connect_cover_art(now).unwrap();
    harness.drive(1024);
    assert!(harness.controller.is_cover_art_connected());

    let handle = ImageHandle::new(COVER_ART_HANDLE).unwrap();
    harness
        .controller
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
fn cover_art_requires_an_enabled_configuration() {
    let now = Instant::from_micros(0);
    let mut target = AvrcpTarget::new(AvrcpConfig::default()).unwrap();
    assert_eq!(
        target.respond_cover_art_error(now, ResponseCode::NotFound),
        Err(bt_classic_avrcp::Error::Unsupported)
    );
}
