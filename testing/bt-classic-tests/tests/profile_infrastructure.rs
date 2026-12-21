//! Profile infrastructure: EIR advertisements, record composition, and the
//! profile UUID and record-handle conventions.
//!
//! These tests drive the public core API with the profile vector families in
//! `bt-classic-test-vectors`, so a new profile crate can reuse the same corpus.

mod support;

use bt_classic_a2dp::sdp as a2dp_sdp;
use bt_classic_core::{
    ConfigKind, DefaultHost, Event, HostConfig, SdpConfig, ServiceRecord, ServiceSet, sdp,
    sdp::A2DP_HANDLE_RANGE, sdp::AVRCP_HANDLE_RANGE, sdp::Attribute, sdp::HFP_HANDLE_RANGE,
    sdp::HID_HANDLE_RANGE, sdp::HSP_HANDLE_RANGE, sdp::MAP_HANDLE_RANGE, sdp::OBEX_HANDLE_RANGE,
    sdp::OBEX_PSM, sdp::PBAP_HANDLE_RANGE, sdp::RFCOMM_HANDLE_RANGE, sdp::SERVICE_CLASS_ID_LIST,
    sdp::Value, sdp_services_from_records,
};
use bt_classic_test_vectors::{EirBuildOp, EirEncodeVector, ProfileKind, ProfileUuid, load};
use bt_core::{
    ClassOfDevice, Eir, EirAdvertisement, Instant, Status, Uuid, hci::codes::op, well_known,
};
use support::fake_controller::FakeController;

/// Builds an advertisement from a vector's ordered operations.
fn advertisement_from(vector: &EirEncodeVector) -> EirAdvertisement {
    let mut advertisement = EirAdvertisement::new();
    advertisement.set_fec_required(vector.fec_required);
    for operation in &vector.build {
        let result = match operation {
            EirBuildOp::Flags(value) => advertisement.add_flags(*value),
            EirBuildOp::ServiceUuids16 { complete, uuids } => {
                advertisement.add_service_uuids16(*complete, uuids)
            }
            EirBuildOp::ServiceUuids32 { complete, uuids } => {
                advertisement.add_service_uuids32(*complete, uuids)
            }
            EirBuildOp::ServiceUuids128 { complete, uuids } => {
                advertisement.add_service_uuids128(*complete, uuids)
            }
            EirBuildOp::LocalName(name) => advertisement.add_local_name(name),
            EirBuildOp::ShortenedLocalName(name) => advertisement.add_shortened_local_name(name),
            EirBuildOp::ClassOfDevice(value) => {
                advertisement.add_class_of_device(ClassOfDevice::new(*value))
            }
            EirBuildOp::TxPower(power) => advertisement.add_tx_power(*power),
            EirBuildOp::ServiceData { uuid, data } => advertisement.add_service_data(*uuid, data),
            EirBuildOp::ManufacturerData { company_id, data } => {
                advertisement.add_manufacturer_data(*company_id, data)
            }
        };
        result.unwrap_or_else(|error| panic!("{}: {error:?}", vector.id));
    }
    advertisement
}

fn constant_for_profile_uuid(name: &str) -> Uuid {
    match name {
        "rfcomm" => well_known::RFCOMM,
        "obex" => well_known::OBEX,
        "l2cap" => well_known::L2CAP,
        "avctp" => well_known::AVCTP,
        "avdtp" => well_known::AVDTP,
        "hsp-headset" => well_known::HEADSET,
        "hsp-audio-gateway" => well_known::HEADSET_AUDIO_GATEWAY,
        "a2dp-source" => well_known::A2DP_SOURCE,
        "a2dp-sink" => well_known::A2DP_SINK,
        "avrcp-target" => well_known::AVRCP_TARGET,
        "advanced-audio-distribution" => well_known::ADVANCED_AUDIO_DISTRIBUTION,
        "avrcp" => well_known::AVRCP,
        "avrcp-controller" => well_known::AVRCP_CONTROLLER,
        "basic-imaging" => well_known::BASIC_IMAGING,
        "imaging-responder" => well_known::IMAGING_RESPONDER,
        "imaging-automatic-archive" => well_known::IMAGING_AUTOMATIC_ARCHIVE,
        "imaging-referenced-objects" => well_known::IMAGING_REFERENCED_OBJECTS,
        "hfp-hands-free" => well_known::HANDS_FREE,
        "hfp-audio-gateway" => well_known::HANDS_FREE_AUDIO_GATEWAY,
        "pbap-pce" => well_known::PHONEBOOK_ACCESS_PCE,
        "pbap-pse" => well_known::PHONEBOOK_ACCESS_PSE,
        "pbap" => well_known::PHONEBOOK_ACCESS,
        "map-mas" => well_known::MESSAGE_ACCESS_SERVER,
        "map-mns" => well_known::MESSAGE_NOTIFICATION_SERVER,
        "map" => well_known::MESSAGE_ACCESS_PROFILE,
        "cover-art-obex" => well_known::COVER_ART_OBEX,
        "hidp" => well_known::HIDP,
        "human-interface-device" => well_known::HUMAN_INTERFACE_DEVICE,
        "bnep" => well_known::BNEP,
        "panu" => well_known::PAN_USER,
        "nap" => well_known::NETWORK_ACCESS_POINT,
        "gn" => well_known::GROUP_NETWORK,
        other => panic!("unknown profile UUID name `{other}`"),
    }
}

fn constant_for_uuid16(value: u16) -> Uuid {
    match value {
        0x0003 => well_known::RFCOMM,
        0x0008 => well_known::OBEX,
        0x000f => well_known::BNEP,
        0x0011 => well_known::HIDP,
        0x0017 => well_known::AVCTP,
        0x0019 => well_known::AVDTP,
        0x0100 => well_known::L2CAP,
        0x1108 => well_known::HEADSET,
        0x110a => well_known::A2DP_SOURCE,
        0x110b => well_known::A2DP_SINK,
        0x110c => well_known::AVRCP_TARGET,
        0x110d => well_known::ADVANCED_AUDIO_DISTRIBUTION,
        0x110e => well_known::AVRCP,
        0x110f => well_known::AVRCP_CONTROLLER,
        0x1112 => well_known::HEADSET_AUDIO_GATEWAY,
        0x1115 => well_known::PAN_USER,
        0x1116 => well_known::NETWORK_ACCESS_POINT,
        0x1117 => well_known::GROUP_NETWORK,
        0x111a => well_known::BASIC_IMAGING,
        0x111b => well_known::IMAGING_RESPONDER,
        0x111c => well_known::IMAGING_AUTOMATIC_ARCHIVE,
        0x111d => well_known::IMAGING_REFERENCED_OBJECTS,
        0x111e => well_known::HANDS_FREE,
        0x111f => well_known::HANDS_FREE_AUDIO_GATEWAY,
        0x1124 => well_known::HUMAN_INTERFACE_DEVICE,
        0x112e => well_known::PHONEBOOK_ACCESS_PCE,
        0x112f => well_known::PHONEBOOK_ACCESS_PSE,
        0x1130 => well_known::PHONEBOOK_ACCESS,
        0x1132 => well_known::MESSAGE_ACCESS_SERVER,
        0x1133 => well_known::MESSAGE_NOTIFICATION_SERVER,
        0x1134 => well_known::MESSAGE_ACCESS_PROFILE,
        other => panic!("unknown profile UUID {other:#06x}"),
    }
}

#[test]
fn eir_encode_vectors_match_the_builder() {
    let corpus = load().expect("corpus loads");
    assert!(!corpus.eir_encode.is_empty());

    for vector in &corpus.eir_encode {
        let advertisement = advertisement_from(vector);
        assert_eq!(
            advertisement.as_bytes(),
            vector.raw.as_slice(),
            "{}",
            vector.id
        );
        assert_eq!(
            advertisement.fec_required(),
            vector.fec_required,
            "{}",
            vector.id
        );
    }
}

#[test]
fn profile_uuid_vectors_match_the_constants() {
    let corpus = load().expect("corpus loads");
    assert!(!corpus.profile_uuids.is_empty());

    for vector in &corpus.profile_uuids {
        let value = match vector.uuid {
            ProfileUuid::Uuid16(uuid) => Uuid::Uuid16(uuid),
            ProfileUuid::Uuid128(uuid) => Uuid::Uuid128(uuid),
        };
        assert!(
            constant_for_profile_uuid(&vector.name).matches(value),
            "{} disagrees with `well_known`",
            vector.id
        );
    }

    assert!(well_known::COVER_ART_OBEX.matches(Uuid::Uuid128([
        0x71, 0x63, 0xdd, 0x54, 0x4a, 0x7e, 0x11, 0xe2, 0xb4, 0x7c, 0x00, 0x50, 0xc2, 0x49, 0x00,
        0x48,
    ])));
    assert_eq!(OBEX_PSM, 0x1001);
    assert!(well_known::PHONEBOOK_ACCESS_PCE.matches(Uuid::Uuid16(0x112e)));
    assert!(well_known::PHONEBOOK_ACCESS_PSE.matches(Uuid::Uuid16(0x112f)));
    assert!(well_known::PHONEBOOK_ACCESS.matches(Uuid::Uuid16(0x1130)));
    assert!(well_known::MESSAGE_ACCESS_SERVER.matches(Uuid::Uuid16(0x1132)));
    assert!(well_known::MESSAGE_NOTIFICATION_SERVER.matches(Uuid::Uuid16(0x1133)));
    assert!(well_known::MESSAGE_ACCESS_PROFILE.matches(Uuid::Uuid16(0x1134)));
    assert!(well_known::BNEP.matches(Uuid::Uuid16(0x000f)));
    assert!(well_known::PAN_USER.matches(Uuid::Uuid16(0x1115)));
    assert!(well_known::NETWORK_ACCESS_POINT.matches(Uuid::Uuid16(0x1116)));
    assert!(well_known::GROUP_NETWORK.matches(Uuid::Uuid16(0x1117)));
}

#[test]
fn profile_sdp_vectors_match_ranges_and_constants() {
    let corpus = load().expect("corpus loads");
    assert!(!corpus.profile_sdp.is_empty());

    for vector in &corpus.profile_sdp {
        let range = match vector.profile {
            ProfileKind::Hsp => HSP_HANDLE_RANGE,
            ProfileKind::Hfp => HFP_HANDLE_RANGE,
            ProfileKind::Avrcp => AVRCP_HANDLE_RANGE,
            ProfileKind::Bip => OBEX_HANDLE_RANGE,
            ProfileKind::A2dp => A2DP_HANDLE_RANGE,
        };
        assert_eq!(vector.handle_range, range, "{}", vector.id);

        for uuid in &vector.service_class_ids {
            let _ = constant_for_uuid16(*uuid);
        }
        for uuid in &vector.protocols {
            let _ = constant_for_uuid16(*uuid);
        }
        if let Some(uuid) = vector.profile_uuid {
            let _ = constant_for_uuid16(uuid);
        }
        for uuid in &vector.eir_uuids16 {
            let _ = constant_for_uuid16(*uuid);
            assert!(
                vector.service_class_ids.contains(uuid),
                "{} advertises {uuid:#06x} in EIR but not in SDP",
                vector.id
            );
        }

        let has = |uuid: Uuid| {
            vector
                .service_class_ids
                .iter()
                .any(|value| constant_for_uuid16(*value).matches(uuid))
        };
        match (vector.profile, vector.role.as_str()) {
            (ProfileKind::Hsp, "headset") => assert!(has(well_known::HEADSET)),
            (ProfileKind::Hsp, "audio-gateway") => {
                assert!(has(well_known::HEADSET_AUDIO_GATEWAY))
            }
            (ProfileKind::Hfp, "hands-free") => assert!(has(well_known::HANDS_FREE)),
            (ProfileKind::Hfp, "audio-gateway") => {
                assert!(has(well_known::HANDS_FREE_AUDIO_GATEWAY))
            }
            (ProfileKind::Avrcp, "target") => {
                assert!(has(well_known::AVRCP_TARGET));
                assert!(has(well_known::AVRCP));
            }
            (ProfileKind::Avrcp, "controller") => {
                assert!(has(well_known::AVRCP));
                assert!(has(well_known::AVRCP_CONTROLLER));
            }
            (ProfileKind::Bip, "cover-art-responder") => {
                assert!(has(well_known::IMAGING_RESPONDER))
            }
            (ProfileKind::A2dp, "source") => {
                assert!(has(well_known::A2DP_SOURCE));
                assert!(has(well_known::ADVANCED_AUDIO_DISTRIBUTION));
            }
            (ProfileKind::A2dp, "sink") => {
                assert!(has(well_known::A2DP_SINK));
                assert!(has(well_known::ADVANCED_AUDIO_DISTRIBUTION));
            }
            (profile, role) => panic!("unexpected {} role `{role}`", profile_name(profile)),
        }
    }
}

fn profile_name(profile: ProfileKind) -> &'static str {
    match profile {
        ProfileKind::Hsp => "HSP",
        ProfileKind::Hfp => "HFP",
        ProfileKind::Avrcp => "AVRCP",
        ProfileKind::Bip => "BIP",
        ProfileKind::A2dp => "A2DP",
    }
}

// Placeholder records for profiles whose crates are not linked into this test.
// Every record carries the required `ServiceClassIDList`; the handle attribute
// is synthesized by the SDP server from `ServiceRecord::handle`.
static PLACEHOLDER_CLASSES: &[Value<'static>] = &[Value::Uuid(well_known::SERIAL_PORT)];
static PLACEHOLDER_ATTRIBUTES: &[Attribute] = &[Attribute::new(
    SERVICE_CLASS_ID_LIST,
    Value::Sequence(PLACEHOLDER_CLASSES),
)];

static HSP_RECORD: ServiceRecord =
    ServiceRecord::new(HSP_HANDLE_RANGE.0 + 1, PLACEHOLDER_ATTRIBUTES);
static HFP_RECORD: ServiceRecord =
    ServiceRecord::new(HFP_HANDLE_RANGE.0 + 1, PLACEHOLDER_ATTRIBUTES);
static AVRCP_RECORD: ServiceRecord =
    ServiceRecord::new(AVRCP_HANDLE_RANGE.0 + 1, PLACEHOLDER_ATTRIBUTES);
static BIP_RECORD: ServiceRecord =
    ServiceRecord::new(OBEX_HANDLE_RANGE.0 + 1, PLACEHOLDER_ATTRIBUTES);
static RFCOMM_RECORD: ServiceRecord =
    ServiceRecord::new(RFCOMM_HANDLE_RANGE.0 + 1, PLACEHOLDER_ATTRIBUTES);
static HID_RECORD: ServiceRecord =
    ServiceRecord::new(HID_HANDLE_RANGE.0 + 1, PLACEHOLDER_ATTRIBUTES);
static PBAP_RECORD: ServiceRecord =
    ServiceRecord::new(PBAP_HANDLE_RANGE.0 + 1, PLACEHOLDER_ATTRIBUTES);
static MAP_MAS_RECORD: ServiceRecord =
    ServiceRecord::new(MAP_HANDLE_RANGE.0, PLACEHOLDER_ATTRIBUTES);
static MAP_MNS_RECORD: ServiceRecord =
    ServiceRecord::new(MAP_HANDLE_RANGE.0 + 1, PLACEHOLDER_ATTRIBUTES);

static COMBINED_RECORDS: &[ServiceRecord] = &[
    a2dp_sdp::AUDIO_SOURCE_RECORD,
    a2dp_sdp::AUDIO_SINK_RECORD,
    HSP_RECORD,
    HFP_RECORD,
    AVRCP_RECORD,
    BIP_RECORD,
    RFCOMM_RECORD,
    HID_RECORD,
    PBAP_RECORD,
    MAP_MAS_RECORD,
    MAP_MNS_RECORD,
];

static COMBINED_SERVICES: ServiceSet = sdp_services_from_records![
    a2dp_sdp::AUDIO_SOURCE_RECORD,
    a2dp_sdp::AUDIO_SINK_RECORD,
    HSP_RECORD,
    HFP_RECORD,
    AVRCP_RECORD,
    BIP_RECORD,
    RFCOMM_RECORD,
    HID_RECORD,
    PBAP_RECORD,
    MAP_MAS_RECORD,
    MAP_MNS_RECORD,
];

#[test]
fn records_from_several_profiles_compose() {
    sdp::server::validate_records(COMBINED_RECORDS)
        .expect("disjoint profile ranges must validate together");

    let config = HostConfig {
        sdp: SdpConfig {
            services: COMBINED_SERVICES,
            ..SdpConfig::default()
        },
        ..HostConfig::default()
    };
    config.sdp.validate().expect("combined database is valid");
    let _stack = DefaultHost::new(config);

    let handles: Vec<u32> = COMBINED_RECORDS
        .iter()
        .map(|record| record.handle)
        .collect();
    let unique: std::collections::BTreeSet<u32> = handles.iter().copied().collect();
    assert_eq!(unique.len(), handles.len());
}

#[test]
fn duplicate_handles_fail_validation() {
    let duplicate = [a2dp_sdp::AUDIO_SOURCE_RECORD, a2dp_sdp::AUDIO_SOURCE_RECORD];
    assert_eq!(
        sdp::server::validate_records(&duplicate),
        Err(sdp::SdpError::InvalidServiceRecordHandle)
    );
}

#[test]
fn initialization_writes_the_configured_eir() {
    let corpus = load().expect("corpus loads");
    let vector = corpus
        .eir_encode
        .iter()
        .find(|vector| vector.id == "eir.encode.audio_sink")
        .expect("audio sink EIR vector");
    let advertisement = advertisement_from(vector);

    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let config = HostConfig {
        // The host appends the name record from `local_name`; use the same name
        // the vector already carries so the encoded advertisement is unchanged.
        local_name: "Audio Sink".try_into().expect("name fits"),
        eir: Some(advertisement),
        scan_enable: bt_classic_core::ScanEnable::Both,
        ..HostConfig::default()
    };
    let mut stack = DefaultHost::new(config);
    stack.init(now);
    let outcome = controller
        .run_until_ready(&mut stack, now)
        .expect("initialization should succeed");

    let opcodes: Vec<u16> = outcome
        .commands
        .iter()
        .map(|command| command.opcode)
        .collect();
    let class_index = opcodes
        .iter()
        .position(|opcode| *opcode == op::WRITE_CLASS_OF_DEVICE)
        .expect("Write Class of Device");
    let eir_index = opcodes
        .iter()
        .position(|opcode| *opcode == op::WRITE_EXTENDED_INQUIRY_RESPONSE)
        .expect("Write Extended Inquiry Response");
    let scan_index = opcodes
        .iter()
        .position(|opcode| *opcode == op::WRITE_SCAN_ENABLE)
        .expect("Write Scan Enable");
    assert!(class_index < eir_index && eir_index < scan_index);

    let packet = &outcome.commands[eir_index].packet;
    assert_eq!(
        packet[0..2],
        op::WRITE_EXTENDED_INQUIRY_RESPONSE.to_le_bytes()
    );
    assert_eq!(packet[2], 241);
    assert_eq!(packet[3], u8::from(advertisement.fec_required()));
    assert_eq!(
        &packet[4..4 + advertisement.len()],
        advertisement.as_bytes()
    );
    assert!(
        packet[4 + advertisement.len()..]
            .iter()
            .all(|byte| *byte == 0)
    );

    let stored = stack.eir().expect("configured EIR");
    assert_eq!(stored.as_bytes(), advertisement.as_bytes());
}

#[test]
fn set_eir_queues_the_command() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = DefaultHost::new(HostConfig::default());
    stack.init(now);
    controller
        .run_until_ready(&mut stack, now)
        .expect("initialization should succeed");

    let mut advertisement = EirAdvertisement::new();
    advertisement.add_flags(0x06).unwrap();
    advertisement
        .add_service_uuids16(true, &[0x110a, 0x110d])
        .unwrap();
    advertisement.set_fec_required(true);

    stack.set_eir(advertisement).expect("EIR update");
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].opcode, op::WRITE_EXTENDED_INQUIRY_RESPONSE);
    assert_eq!(commands[0].packet[3], 1);
    // The host appends the device name from `local_name` to every EIR it writes.
    let written = advertisement.with_local_name("bt-classic-core");
    assert_eq!(
        written.len(),
        advertisement.len() + 2 + "bt-classic-core".len()
    );
    assert_eq!(
        &commands[0].packet[4..4 + written.len()],
        written.as_bytes()
    );
    assert!(
        stack.eir().is_none(),
        "the advertisement is cached only after the controller accepts it"
    );

    controller.complete_default(&mut stack, now, &commands[0]);
    assert_eq!(stack.eir().unwrap().as_bytes(), advertisement.as_bytes());
    assert_eq!(
        stack.poll_event(),
        Some(Event::ConfigChanged {
            kind: ConfigKind::ExtendedInquiryResponse,
            status: Status::SUCCESS,
        })
    );
}

#[test]
fn set_local_name_rewrites_the_eir_name() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = DefaultHost::new(HostConfig::default());
    stack.init(now);
    controller
        .run_until_ready(&mut stack, now)
        .expect("initialization should succeed");

    let mut advertisement = EirAdvertisement::new();
    advertisement.add_flags(0x06).unwrap();
    stack.set_eir(advertisement).expect("EIR update");
    let commands = controller.poll_commands(&mut stack);
    controller.complete_default(&mut stack, now, &commands[0]);
    assert!(matches!(
        stack.poll_event(),
        Some(Event::ConfigChanged {
            kind: ConfigKind::ExtendedInquiryResponse,
            ..
        })
    ));

    stack.set_local_name("renamed").expect("name update");
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].opcode, op::WRITE_LOCAL_NAME);
    controller.complete_default(&mut stack, now, &commands[0]);
    assert!(matches!(
        stack.poll_event(),
        Some(Event::ConfigChanged {
            kind: ConfigKind::LocalName,
            ..
        })
    ));

    // The rename rewrites the EIR so its name record follows `local_name`.
    let commands = controller.poll_commands(&mut stack);
    assert_eq!(commands.len(), 1);
    assert_eq!(commands[0].opcode, op::WRITE_EXTENDED_INQUIRY_RESPONSE);
    let eir = Eir::new(&commands[0].packet[4..]);
    assert_eq!(
        eir.local_name_with_kind(),
        Some((bt_core::NameKind::Complete, &b"renamed"[..]))
    );
    controller.complete_default(&mut stack, now, &commands[0]);
    assert!(matches!(
        stack.poll_event(),
        Some(Event::ConfigChanged {
            kind: ConfigKind::ExtendedInquiryResponse,
            ..
        })
    ));
}

#[test]
fn eir_configuration_is_optional() {
    let now = Instant::from_micros(0);
    let controller = FakeController::default();
    let mut stack = DefaultHost::new(HostConfig::default());
    stack.init(now);
    let outcome = controller
        .run_until_ready(&mut stack, now)
        .expect("initialization should succeed");
    assert!(
        outcome
            .commands
            .iter()
            .all(|command| command.opcode != op::WRITE_EXTENDED_INQUIRY_RESPONSE)
    );
    assert!(stack.eir().is_none());
}
