//! Two-stack AVRCP tests: SDP discovery, AVCTP control, notifications,
//! absolute volume, metadata, browsing, timeouts, malformed input, and
//! teardown.

mod support;

use std::collections::VecDeque;

use bt_classic_avrcp::{
    AvrcpAction, AvrcpConfig, AvrcpController, AvrcpEvent, AvrcpInput, AvrcpState, AvrcpStatus,
    AvrcpTarget, ElementAttributes, NotificationEvent, PassthroughOperation, PlayStatus,
    TargetConfig, avrcp_target_record,
    pdu::{
        MEDIA_ATTRIBUTE_ARTIST, MEDIA_ATTRIBUTE_TITLE, PDU_GET_TOTAL_NUMBER_OF_ITEMS,
        PDU_SET_BROWSED_PLAYER, SCOPE_MEDIA_PLAYER,
    },
};
use bt_classic_core::{
    AttributeList, BdAddr, ChannelDirection, ChannelId, ConnHandle, DefaultStack,
    Event as CoreEvent, Instant, L2capChannelParams, PsmPolicy, SdpConfig, SecurityRequirements,
    ServiceRecord, StackConfig, Status,
};
use support::stack::{PEER_A, PEER_B, Pair};

const CONTROL_PSM: u16 = 0x0017;
const BROWSING_PSM: u16 = 0x001b;
const TARGET_FEATURES: u16 = 0x0071;

static TARGET_RECORDS: [ServiceRecord; 1] =
    *avrcp_target_record!(TARGET_FEATURES, bt_classic_avrcp::sdp::AVRCP_VERSION_1_5);
static TARGET_DATABASE: &[ServiceRecord] = &TARGET_RECORDS;

#[derive(Clone, Debug)]
enum Forwarded {
    Connected {
        handle: ConnHandle,
        addr: BdAddr,
    },
    Request {
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
    },
    Opened {
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        mtu: u16,
        direction: ChannelDirection,
    },
    Data {
        handle: ConnHandle,
        cid: ChannelId,
        data: Vec<u8>,
    },
    Closed {
        handle: ConnHandle,
        cid: ChannelId,
        reason: Status,
    },
    TxReady {
        cid: ChannelId,
    },
    SecurityRequired {
        handle: ConnHandle,
        requirements: SecurityRequirements,
    },
    Disconnected {
        handle: ConnHandle,
        reason: Status,
    },
    SdpRecord {
        handle: ConnHandle,
        record_handle: u32,
        attributes: Vec<u8>,
    },
    SdpComplete {
        handle: ConnHandle,
        total_records: u16,
    },
    SdpMore {
        handle: ConnHandle,
    },
    SdpError {
        handle: ConnHandle,
        error: bt_classic_core::SdpError,
    },
}

impl Forwarded {
    fn as_input(&self) -> AvrcpInput<'_> {
        match self {
            Self::Connected { handle, addr } => AvrcpInput::Connected {
                handle: *handle,
                addr: *addr,
            },
            Self::Request { handle, cid, psm } => AvrcpInput::L2capChannelRequest {
                handle: *handle,
                cid: *cid,
                psm: *psm,
            },
            Self::Opened {
                handle,
                cid,
                psm,
                mtu,
                direction,
            } => AvrcpInput::L2capChannelOpened {
                handle: *handle,
                cid: *cid,
                psm: *psm,
                mtu: *mtu,
                direction: *direction,
            },
            Self::Data { handle, cid, data } => AvrcpInput::L2capData {
                handle: *handle,
                cid: *cid,
                data,
            },
            Self::Closed {
                handle,
                cid,
                reason,
            } => AvrcpInput::L2capChannelClosed {
                handle: *handle,
                cid: *cid,
                reason: *reason,
            },
            Self::TxReady { cid } => AvrcpInput::L2capTxReady { cid: *cid },
            Self::SecurityRequired {
                handle,
                requirements,
            } => AvrcpInput::SecurityRequired {
                handle: *handle,
                requirements: *requirements,
            },
            Self::Disconnected { handle, reason } => AvrcpInput::Disconnected {
                handle: *handle,
                reason: *reason,
            },
            Self::SdpRecord {
                handle,
                record_handle,
                attributes,
            } => AvrcpInput::SdpServiceRecord {
                handle: *handle,
                record_handle: *record_handle,
                attributes: AttributeList::new(attributes),
            },
            Self::SdpComplete {
                handle,
                total_records,
            } => AvrcpInput::SdpComplete {
                handle: *handle,
                total_records: *total_records,
            },
            Self::SdpMore { handle } => AvrcpInput::SdpMore { handle: *handle },
            Self::SdpError { handle, error } => AvrcpInput::SdpError {
                handle: *handle,
                error: *error,
            },
        }
    }
}

fn drain_core(stack: &mut DefaultStack) -> Vec<Forwarded> {
    let mut forwarded = Vec::new();
    while let Some(event) = stack.poll_event() {
        match event {
            CoreEvent::Connected { handle, addr, .. } => {
                forwarded.push(Forwarded::Connected { handle, addr })
            }
            CoreEvent::L2capChannelRequest { handle, cid, psm } => {
                forwarded.push(Forwarded::Request { handle, cid, psm })
            }
            CoreEvent::L2capChannelOpened {
                handle,
                cid,
                psm,
                mtu,
                direction,
            } => forwarded.push(Forwarded::Opened {
                handle,
                cid,
                psm,
                mtu,
                direction,
            }),
            CoreEvent::L2capData { handle, cid, data } => forwarded.push(Forwarded::Data {
                handle,
                cid,
                data: data.to_vec(),
            }),
            CoreEvent::L2capChannelClosed {
                handle,
                cid,
                reason,
            } => forwarded.push(Forwarded::Closed {
                handle,
                cid,
                reason,
            }),
            CoreEvent::L2capTxReady { cid } => forwarded.push(Forwarded::TxReady { cid }),
            CoreEvent::SecurityRequired {
                handle,
                requirements,
                ..
            } => forwarded.push(Forwarded::SecurityRequired {
                handle,
                requirements,
            }),
            CoreEvent::Disconnected { handle, reason, .. } => {
                forwarded.push(Forwarded::Disconnected { handle, reason })
            }
            CoreEvent::SdpServiceRecord {
                handle,
                record_handle,
                attributes,
            } => forwarded.push(Forwarded::SdpRecord {
                handle,
                record_handle,
                attributes: attributes.as_bytes().to_vec(),
            }),
            CoreEvent::SdpComplete {
                handle,
                total_records,
            } => forwarded.push(Forwarded::SdpComplete {
                handle,
                total_records,
            }),
            CoreEvent::SdpMore { handle } => forwarded.push(Forwarded::SdpMore { handle }),
            CoreEvent::SdpError { handle, error } => {
                forwarded.push(Forwarded::SdpError { handle, error })
            }
            _ => {}
        }
    }
    forwarded
}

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
        AvrcpEvent::Disconnected { .. } => Seen::Disconnected,
        AvrcpEvent::SecurityRequired { .. } => {
            Seen::Error(bt_classic_avrcp::Error::InsufficientSecurity)
        }
        AvrcpEvent::Error(error) => Seen::Error(error),
    }
}

struct Harness {
    pair: Pair,
    controller: AvrcpController,
    target: AvrcpTarget,
    controller_seen: Vec<Seen>,
    target_seen: Vec<Seen>,
    retry_a: VecDeque<(ChannelId, Vec<u8>)>,
    retry_b: VecDeque<(ChannelId, Vec<u8>)>,
    retry_connect_a: VecDeque<(ConnHandle, u16, L2capChannelParams)>,
    retry_connect_b: VecDeque<(ConnHandle, u16, L2capChannelParams)>,
}

impl Harness {
    fn new() -> Self {
        let target_config = StackConfig {
            sdp: SdpConfig {
                server: Some(TARGET_DATABASE),
                ..SdpConfig::default()
            },
            ..StackConfig::default()
        };

        let mut pair = Pair::with_configs(1024, StackConfig::default(), target_config);
        pair.b
            .register_psm(CONTROL_PSM, PsmPolicy::manual(672))
            .unwrap();
        pair.b
            .register_psm(BROWSING_PSM, PsmPolicy::manual(672))
            .unwrap();

        let now = pair.now;
        let handle = pair.handle;
        let mut controller = AvrcpController::new(AvrcpConfig::default()).unwrap();
        let mut target = AvrcpTarget::new(AvrcpConfig {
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
            retry_a: VecDeque::new(),
            retry_b: VecDeque::new(),
            retry_connect_a: VecDeque::new(),
            retry_connect_b: VecDeque::new(),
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

        self.retry_connect_a.retain(|(handle, psm, params)| {
            matches!(
                self.pair
                    .a
                    .l2cap_connect_with_params(now, *handle, *psm, *params),
                Err(bt_classic_core::Error::WouldBlock)
            )
        });
        self.retry_connect_b.retain(|(handle, psm, params)| {
            matches!(
                self.pair
                    .b
                    .l2cap_connect_with_params(now, *handle, *psm, *params),
                Err(bt_classic_core::Error::WouldBlock)
            )
        });
        self.retry_a.retain(|(cid, data)| {
            self.pair.a.l2cap_send(*cid, data) == Err(bt_classic_core::Error::WouldBlock)
        });
        self.retry_b.retain(|(cid, data)| {
            self.pair.b.l2cap_send(*cid, data) == Err(bt_classic_core::Error::WouldBlock)
        });

        while let Some(action) = self.controller.poll_action() {
            apply_action(
                action,
                &mut self.pair.a,
                &mut self.retry_a,
                &mut self.retry_connect_a,
                now,
            );
        }
        while let Some(action) = self.target.poll_action() {
            apply_action(
                action,
                &mut self.pair.b,
                &mut self.retry_b,
                &mut self.retry_connect_b,
                now,
            );
        }
    }

    fn forward(&mut self) {
        let now = self.pair.now;
        for event in drain_core(&mut self.pair.a) {
            let input = event.as_input();
            let _ = self.controller.handle_core_event(now, input);
        }
        for event in drain_core(&mut self.pair.b) {
            let input = event.as_input();
            let _ = self.target.handle_core_event(now, input);
        }
    }

    fn collect_events(&mut self) {
        while let Some(event) = self.controller.poll_event() {
            self.controller_seen.push(seen(event));
        }
        while let Some(event) = self.target.poll_event() {
            self.target_seen.push(seen(event));
        }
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

fn apply_action(
    action: AvrcpAction<'_>,
    stack: &mut DefaultStack,
    retry: &mut VecDeque<(ChannelId, Vec<u8>)>,
    retry_connect: &mut VecDeque<(ConnHandle, u16, L2capChannelParams)>,
    now: Instant,
) {
    match action {
        AvrcpAction::SdpConnect { handle } => {
            let _ = stack.sdp_connect(now, handle);
        }
        AvrcpAction::SdpSearch {
            handle,
            pattern,
            attributes,
            max_bytes,
        } => {
            let _ = stack.sdp_search_attributes(handle, pattern, attributes, max_bytes);
        }
        AvrcpAction::SdpContinue { handle } => {
            let _ = stack.sdp_continue(handle);
        }
        AvrcpAction::SdpDisconnect { handle } => {
            let _ = stack.sdp_disconnect(handle);
        }
        AvrcpAction::L2capConnect {
            handle,
            psm,
            params,
        } => {
            if stack.l2cap_connect_with_params(now, handle, psm, params)
                == Err(bt_classic_core::Error::WouldBlock)
            {
                retry_connect.push_back((handle, psm, params));
            }
        }
        AvrcpAction::L2capAccept { cid, params } => {
            let _ = stack.l2cap_accept_with_params(cid, params);
        }
        AvrcpAction::L2capReject { cid, result } => {
            let _ = stack.l2cap_reject(cid, result);
        }
        AvrcpAction::L2capSend { cid, data } => {
            if stack.l2cap_send(cid, data) == Err(bt_classic_core::Error::WouldBlock) {
                retry.push_back((cid, data.to_vec()));
            }
        }
        AvrcpAction::L2capDisconnect { cid } => {
            let _ = stack.l2cap_disconnect(cid);
        }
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
