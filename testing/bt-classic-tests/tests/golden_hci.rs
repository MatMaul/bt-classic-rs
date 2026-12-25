//! Golden vectors: HCI commands, HCI events, and ACL headers.

mod support;

use std::collections::BTreeSet;

use bt_classic_core::{
    CodingFormat, Command, FlowControlEnable, InquiryMode, RetransmissionEffort, ScanActivity,
    ScanEnable, ScanType, ScoLinkType, ScoParams, ScoPcmIntParams, VoiceSetting, hci,
    hci::HciEvent,
};
use bt_classic_test_vectors::{
    AclOutcome, BcName, EventExpect, EventOutcome, HciEventVector, InquiryRecordExpect, PbName,
    load,
};
use bt_core::{
    AclHeader, AclPacket, AuthenticationRequirements, BdAddr, BroadcastFlag, ClassOfDevice,
    ConnHandle, DisconnectReason, Error, HostRejectReason, IoCapabilities,
    IoCapabilityNegativeReplyReason, LinkKey, OobDataPresent, Passkey, PbFlag, PinCode, Role,
};

fn scan_enable(value: u8) -> ScanEnable {
    match value {
        0 => ScanEnable::None,
        1 => ScanEnable::Inquiry,
        2 => ScanEnable::Page,
        3 => ScanEnable::Both,
        other => panic!("unknown Write Scan Enable value {other:#04x}"),
    }
}

fn inquiry_mode(value: u8) -> InquiryMode {
    match value {
        0 => InquiryMode::Standard,
        1 => InquiryMode::Rssi,
        2 => InquiryMode::RssiAndExtended,
        other => panic!("unknown Write Inquiry Mode value {other:#04x}"),
    }
}

fn scan_type(value: u8) -> ScanType {
    match value {
        0 => ScanType::Standard,
        1 => ScanType::Interlaced,
        other => panic!("unknown scan type value {other:#04x}"),
    }
}

fn scan_activity(vector: &bt_classic_test_vectors::HciCommandVector) -> ScanActivity {
    ScanActivity::new(vector.arg_u16("interval"), vector.arg_u16("window"))
        .unwrap_or_else(|_| panic!("vector {}: invalid scan activity", vector.id))
}

fn role(value: u8) -> Role {
    match Role::from_hci(value) {
        Role::Unknown(raw) => panic!("unknown role value {raw:#04x}"),
        role => role,
    }
}

fn pb_flag(value: PbName) -> PbFlag {
    match value {
        PbName::FirstNonFlushable => PbFlag::FirstNonFlushable,
        PbName::Continuing => PbFlag::Continuing,
        PbName::FirstFlushable => PbFlag::FirstFlushable,
        PbName::Complete => PbFlag::Complete,
    }
}

/// Maps a corpus boundary name to the flag produced by decoding its wire bits.
fn decoded_pb_flag(value: PbName) -> PbFlag {
    match value {
        // The corpus calls wire `0b11` `Complete`; the decoder preserves it as
        // the reserved value instead of treating it as a valid fragment.
        PbName::Complete => PbFlag::Reserved,
        other => pb_flag(other),
    }
}

fn bc_flag(value: BcName) -> BroadcastFlag {
    match value {
        BcName::PointToPoint => BroadcastFlag::PointToPoint,
        BcName::ActivePeripheral => BroadcastFlag::ActivePeripheral,
        BcName::Piconet => BroadcastFlag::Reserved10,
        BcName::Reserved => BroadcastFlag::Reserved11,
    }
}

fn command_from(vector: &bt_classic_test_vectors::HciCommandVector) -> Command {
    let handle = || {
        ConnHandle::new(vector.arg_u16("handle")).unwrap_or_else(|| {
            panic!(
                "vector {}: handle is outside the valid 0x0000..=0x0EFF range",
                vector.id
            )
        })
    };
    let address = || BdAddr::new(vector.arg_bd_addr("address"));
    let link_type = || {
        ScoLinkType::from_hci(vector.arg_u8("link_type"))
            .unwrap_or_else(|| panic!("vector {}: unknown synchronous link type", vector.id))
    };
    let esco = || {
        Some(esco_params_from(
            &vector.arg_bytes("esco_parameters"),
            &vector.id,
        ))
    };
    let sco_params = || ScoParams {
        link_type: link_type(),
        packet_type: vector.arg_u16("packet_type"),
        voice_setting: VoiceSetting::new(vector.arg_u16("voice_setting")),
        max_latency: 0xffff,
        retransmission_effort: RetransmissionEffort::None,
        esco: esco(),
    };

    match vector.command.as_str() {
        "Reset" => Command::Reset,
        "ReadLocalVersionInformation" => Command::ReadLocalVersionInformation,
        "ReadBdAddr" => Command::ReadBdAddr,
        "ReadBufferSize" => Command::ReadBufferSize,
        "ReadLocalSupportedFeatures" => Command::ReadLocalSupportedFeatures,
        "ReadLocalSupportedCommands" => Command::ReadLocalSupportedCommands,
        "ReadLocalExtendedFeatures" => Command::ReadLocalExtendedFeatures {
            page_number: vector.arg_u8("page_number"),
        },
        "SetEventMask" => Command::SetEventMask(vector.arg_u64("mask")),
        "SetEventMaskPage2" => Command::SetEventMaskPage2(vector.arg_u64("mask")),
        "WriteLocalName" => Command::WriteLocalName(
            vector
                .arg_str("name")
                .try_into()
                .expect("local name fits in heapless::String<248>"),
        ),
        "WriteClassOfDevice" => {
            Command::WriteClassOfDevice(ClassOfDevice::new(vector.arg_u32("class_of_device")))
        }
        "WriteExtendedInquiryResponse" => Command::WriteExtendedInquiryResponse {
            fec_required: vector.arg_bool("fec_required"),
            data: vector.arg_array::<240>("data"),
        },
        "WriteInquiryMode" => {
            Command::WriteInquiryMode(inquiry_mode(vector.arg_u8("inquiry_mode")))
        }
        "WriteScanEnable" => Command::WriteScanEnable(scan_enable(vector.arg_u8("scan_enable"))),
        "WriteInquiryScanActivity" => Command::WriteInquiryScanActivity(scan_activity(vector)),
        "WritePageScanActivity" => Command::WritePageScanActivity(scan_activity(vector)),
        "WriteInquiryScanType" => {
            Command::WriteInquiryScanType(scan_type(vector.arg_u8("scan_type")))
        }
        "WritePageScanType" => Command::WritePageScanType(scan_type(vector.arg_u8("scan_type"))),
        "WritePageTimeout" => Command::WritePageTimeout(vector.arg_u16("timeout")),
        "WriteConnectionAcceptTimeout" => {
            Command::WriteConnectionAcceptTimeout(vector.arg_u16("timeout"))
        }
        "WriteLinkSupervisionTimeout" => Command::WriteLinkSupervisionTimeout {
            handle: handle(),
            timeout: vector.arg_u16("timeout"),
        },
        "WriteSimplePairingMode" => Command::WriteSimplePairingMode(vector.arg_bool("enabled")),
        "WriteSecureConnectionsHostSupport" => {
            Command::WriteSecureConnectionsHostSupport(vector.arg_bool("enabled"))
        }
        "WriteAuthenticationEnable" => {
            Command::WriteAuthenticationEnable(vector.arg_bool("enabled"))
        }
        "SetControllerToHostFlowControl" => Command::SetControllerToHostFlowControl(
            FlowControlEnable::from_hci(vector.arg_u8("mode")).expect("known flow-control mode"),
        ),
        "HostBufferSize" => Command::HostBufferSize {
            acl_mtu: vector.arg_u16("acl_mtu"),
            sco_mtu: vector.arg_u8("sco_mtu"),
            acl_packets: vector.arg_u16("acl_packets"),
            sco_packets: vector.arg_u16("sco_packets"),
        },
        "HostNumberOfCompletedPackets" => Command::HostNumberOfCompletedPackets {
            handle: handle(),
            count: vector.arg_u16("count"),
        },
        "WriteSynchronousFlowControlEnable" => {
            Command::WriteSynchronousFlowControlEnable(vector.arg_bool("enabled"))
        }
        "WriteScoPcmIntParam" => Command::WriteScoPcmIntParam(ScoPcmIntParams {
            routing: vector.arg_u8("routing"),
            pcm_interface_rate: vector.arg_u8("pcm_interface_rate"),
            frame_type: vector.arg_u8("frame_type"),
            sync_mode: vector.arg_u8("sync_mode"),
            clock_mode: vector.arg_u8("clock_mode"),
        }),
        "Inquiry" => Command::Inquiry {
            lap: vector.arg_u32("lap"),
            duration: vector.arg_u8("duration"),
            max_responses: vector.arg_u8("max_responses"),
        },
        "InquiryCancel" => Command::InquiryCancel,
        "RemoteNameRequest" => Command::RemoteNameRequest {
            addr: address(),
            page_scan_repetition_mode: vector.arg_u8("page_scan_repetition_mode"),
            clock_offset: vector.arg_u16("clock_offset"),
        },
        "RemoteNameRequestCancel" => Command::RemoteNameRequestCancel(address()),
        "CreateConnection" => Command::CreateConnection {
            addr: address(),
            packet_type: vector.arg_u16("packet_type"),
            page_scan_repetition_mode: vector.arg_u8("page_scan_repetition_mode"),
            clock_offset: vector.arg_u16("clock_offset"),
            allow_role_switch: vector.arg_bool("allow_role_switch"),
        },
        "CreateConnectionCancel" => Command::CreateConnectionCancel(address()),
        "AcceptConnectionRequest" => Command::AcceptConnectionRequest {
            addr: address(),
            role: role(vector.arg_u8("role")),
        },
        "RejectConnectionRequest" => Command::RejectConnectionRequest {
            addr: address(),
            reason: HostRejectReason::new(vector.arg_u8("reason"))
                .expect("permitted reject reason"),
        },
        "ChangeConnectionPacketType" => Command::ChangeConnectionPacketType {
            handle: handle(),
            packet_type: vector.arg_u16("packet_type"),
        },
        "SetupSynchronousConnection" => Command::SetupSynchronousConnection {
            handle: handle(),
            transmit_bandwidth: vector.arg_u32("transmit_bandwidth"),
            receive_bandwidth: vector.arg_u32("receive_bandwidth"),
            max_latency: vector.arg_u16("max_latency"),
            voice_setting: VoiceSetting::new(vector.arg_u16("voice_setting")),
            retransmission_effort: RetransmissionEffort::from_hci(
                vector.arg_u8("retransmission_effort"),
            )
            .expect("known retransmission effort"),
            packet_type: vector.arg_u16("packet_type"),
        },
        "AcceptSynchronousConnectionRequest" => Command::AcceptSynchronousConnectionRequest {
            addr: address(),
            transmit_bandwidth: vector.arg_u32("transmit_bandwidth"),
            receive_bandwidth: vector.arg_u32("receive_bandwidth"),
            max_latency: vector.arg_u16("max_latency"),
            voice_setting: VoiceSetting::new(vector.arg_u16("voice_setting")),
            retransmission_effort: RetransmissionEffort::from_hci(
                vector.arg_u8("retransmission_effort"),
            )
            .expect("known retransmission effort"),
            packet_type: vector.arg_u16("packet_type"),
        },
        "RejectSynchronousConnectionRequest" => Command::RejectSynchronousConnectionRequest {
            addr: address(),
            reason: HostRejectReason::new(vector.arg_u8("reason"))
                .expect("permitted reject reason"),
        },
        "EnhancedSetupSynchronousConnection" => Command::EnhancedSetupSynchronousConnection {
            handle: handle(),
            params: sco_params(),
        },
        "EnhancedAcceptSynchronousConnectionRequest" => {
            Command::EnhancedAcceptSynchronousConnectionRequest {
                addr: address(),
                params: sco_params(),
            }
        }
        "ReadVoiceSetting" => Command::ReadVoiceSetting,
        "WriteVoiceSetting" => {
            Command::WriteVoiceSetting(VoiceSetting::new(vector.arg_u16("voice_setting")))
        }
        "Disconnect" => Command::Disconnect {
            handle: handle(),
            reason: DisconnectReason::new(vector.arg_u8("reason"))
                .expect("permitted disconnect reason"),
        },
        "ReadRemoteSupportedFeatures" => Command::ReadRemoteSupportedFeatures(handle()),
        "ReadRemoteExtendedFeatures" => Command::ReadRemoteExtendedFeatures {
            handle: handle(),
            page_number: vector.arg_u8("page_number"),
        },
        "ReadRemoteVersionInformation" => Command::ReadRemoteVersionInformation(handle()),
        "ReadClockOffset" => Command::ReadClockOffset(handle()),
        "RoleDiscovery" => Command::RoleDiscovery(handle()),
        "AuthenticationRequested" => Command::AuthenticationRequested(handle()),
        "SetConnectionEncryption" => Command::SetConnectionEncryption {
            handle: handle(),
            enable: vector.arg_bool("enable"),
        },
        "ReadEncryptionKeySize" => Command::ReadEncryptionKeySize(handle()),
        "LinkKeyRequestReply" => Command::LinkKeyRequestReply {
            addr: address(),
            key: LinkKey::new(vector.arg_array("key")),
        },
        "LinkKeyRequestNegativeReply" => Command::LinkKeyRequestNegativeReply(address()),
        "PinCodeRequestReply" => Command::PinCodeRequestReply {
            addr: address(),
            pin: PinCode::new(vector.arg_str("pin").as_bytes()).expect("PIN is at most 16 bytes"),
        },
        "PinCodeRequestNegativeReply" => Command::PinCodeRequestNegativeReply(address()),
        "IoCapabilityRequestReply" => Command::IoCapabilityRequestReply {
            addr: address(),
            io_capability: IoCapabilities::from_hci(vector.arg_u8("io_capability"))
                .expect("known IO capability"),
            oob_data_present: OobDataPresent::new(vector.arg_u8("oob_data_present"))
                .expect("known OOB data present value"),
            authentication_requirements: AuthenticationRequirements::from_hci(
                vector.arg_u8("authentication_requirements"),
            ),
        },
        "IoCapabilityRequestNegativeReply" => Command::IoCapabilityRequestNegativeReply {
            addr: address(),
            reason: IoCapabilityNegativeReplyReason::new(vector.arg_u8("reason"))
                .expect("permitted negative reply reason"),
        },
        "UserConfirmationRequestReply" => Command::UserConfirmationRequestReply(address()),
        "UserConfirmationRequestNegativeReply" => {
            Command::UserConfirmationRequestNegativeReply(address())
        }
        "UserPasskeyRequestReply" => Command::UserPasskeyRequestReply {
            addr: address(),
            passkey: Passkey::new(vector.arg_u32("passkey")).expect("passkey is six digits"),
        },
        "UserPasskeyRequestNegativeReply" => Command::UserPasskeyRequestNegativeReply(address()),
        "RemoteOobDataRequestReply" => Command::RemoteOobDataRequestReply {
            addr: address(),
            c: vector.arg_array("c"),
            r: vector.arg_array("r"),
        },
        "RemoteOobExtendedDataRequestReply" => Command::RemoteOobExtendedDataRequestReply {
            addr: address(),
            c_192: vector.arg_array("c_192"),
            r_192: vector.arg_array("r_192"),
            c_256: vector.arg_array("c_256"),
            r_256: vector.arg_array("r_256"),
        },
        "RemoteOobDataRequestNegativeReply" => {
            Command::RemoteOobDataRequestNegativeReply(address())
        }
        other => panic!("vector {}: no dispatcher for command `{other}`", vector.id),
    }
}

fn esco_params_from(bytes: &[u8], id: &str) -> bt_classic_core::EscoParams {
    assert_eq!(
        bytes.len(),
        55,
        "vector {id}: esco_parameters must be 55 bytes"
    );
    let u16_at = |offset: usize| u16::from_le_bytes([bytes[offset], bytes[offset + 1]]);
    let u32_at = |offset: usize| {
        u32::from_le_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
        ])
    };
    let coding_format = |offset: usize| CodingFormat {
        coding_format: bytes[offset],
        company_id: u16_at(offset + 1),
        vendor_specific_codec_id: u16_at(offset + 3),
    };

    bt_classic_core::EscoParams {
        transmit_bandwidth: u32_at(0),
        receive_bandwidth: u32_at(4),
        transmit_coding_format: coding_format(8),
        receive_coding_format: coding_format(13),
        transmit_codec_frame_size: u16_at(18),
        receive_codec_frame_size: u16_at(20),
        input_bandwidth: u32_at(22),
        output_bandwidth: u32_at(26),
        input_coding_format: coding_format(30),
        output_coding_format: coding_format(35),
        input_coded_data_size: u16_at(40),
        output_coded_data_size: u16_at(42),
        input_pcm_data_format: bytes[44],
        output_pcm_data_format: bytes[45],
        input_pcm_sample_payload_msb_position: bytes[46],
        output_pcm_sample_payload_msb_position: bytes[47],
        input_data_path: bt_classic_core::DataPath::new(bytes[48]),
        output_data_path: bt_classic_core::DataPath::new(bytes[49]),
        input_transport_unit_size: bytes[50],
        output_transport_unit_size: bytes[51],
        max_latency: u16_at(52),
        retransmission_effort: RetransmissionEffort::from_hci(bytes[54])
            .expect("known retransmission effort"),
    }
}

#[test]
fn command_vectors_match_reference_encoding() {
    let corpus = load().expect("embedded HCI command vectors must validate");
    assert!(!corpus.hci_commands.is_empty());

    for vector in &corpus.hci_commands {
        let command = command_from(vector);
        assert_eq!(command.opcode(), vector.opcode, "{}", vector.id);
        assert_eq!(
            command.parameter_len(),
            vector.parameters.len(),
            "{}",
            vector.id
        );

        let mut out = [0u8; 259];
        let len = command
            .encode(&mut out)
            .unwrap_or_else(|error| panic!("{}: encode failed: {error:?}", vector.id));
        assert_eq!(&out[..len], vector.packet.as_slice(), "{}", vector.id);
    }
}

#[test]
fn command_vectors_cover_every_command_variant() {
    let corpus = load().expect("embedded HCI command vectors must validate");
    let actual: BTreeSet<&str> = corpus
        .hci_commands
        .iter()
        .map(|vector| vector.command.as_str())
        .collect();
    let expected = support::source_inventory::command_variants();

    for variant in &expected {
        assert!(
            actual.contains(*variant),
            "no encode vector covers `Command::{variant}`"
        );
    }
    assert_eq!(
        actual.len(),
        expected.len(),
        "the corpus contains unknown or duplicate command tags"
    );
}

fn required<T: Copy>(vector: &HciEventVector, field: &str, value: Option<T>) -> T {
    value.unwrap_or_else(|| panic!("vector {} is missing expected field `{field}`", vector.id))
}

fn required_bytes<'a>(
    vector: &HciEventVector,
    field: &str,
    value: &'a Option<Vec<u8>>,
) -> &'a [u8] {
    value
        .as_deref()
        .unwrap_or_else(|| panic!("vector {} is missing expected field `{field}`", vector.id))
}

fn assert_inquiry_results(
    vector: &HciEventVector,
    expected: &[InquiryRecordExpect],
    results: hci::InquiryResults<'_>,
) {
    assert_eq!(results.len(), expected.len(), "{}", vector.id);
    for (actual, expected) in results.zip(expected) {
        assert_eq!(actual.addr, BdAddr::new(expected.address), "{}", vector.id);
        assert_eq!(
            actual.page_scan_repetition_mode, expected.page_scan_repetition_mode,
            "{}",
            vector.id
        );
        assert_eq!(
            actual.class_of_device.raw(),
            expected.class_of_device,
            "{}",
            vector.id
        );
        assert_eq!(actual.clock_offset, expected.clock_offset, "{}", vector.id);
        assert_eq!(actual.rssi, expected.rssi, "{}", vector.id);
    }
}

fn assert_event(vector: &HciEventVector, expected: &EventExpect) {
    let parsed = hci::event::parse(vector.code, &vector.params)
        .unwrap_or_else(|error| panic!("{}: parse failed: {error:?}", vector.id))
        .unwrap_or_else(|| panic!("{}: event was unexpectedly ignored", vector.id));

    match (vector.event.as_str(), parsed) {
        ("InquiryComplete", HciEvent::InquiryComplete { status }) => {
            assert_eq!(
                status.raw(),
                required(vector, "status", expected.status),
                "{}",
                vector.id
            );
        }
        ("InquiryResult", HciEvent::InquiryResult { results }) => {
            assert_inquiry_results(
                vector,
                expected
                    .records
                    .as_deref()
                    .unwrap_or_else(|| panic!("vector {} is missing `records`", vector.id)),
                results,
            );
        }
        ("InquiryResultWithRssi", HciEvent::InquiryResultWithRssi { results }) => {
            assert_inquiry_results(
                vector,
                expected
                    .records
                    .as_deref()
                    .unwrap_or_else(|| panic!("vector {} is missing `records`", vector.id)),
                results,
            );
        }
        (
            "ExtendedInquiryResult",
            HciEvent::ExtendedInquiryResult {
                addr,
                page_scan_repetition_mode,
                class_of_device,
                clock_offset,
                rssi,
                eir,
            },
        ) => {
            assert_eq!(
                addr,
                BdAddr::new(required(vector, "address", expected.address)),
                "{}",
                vector.id
            );
            assert_eq!(
                page_scan_repetition_mode,
                required(
                    vector,
                    "page_scan_repetition_mode",
                    expected.page_scan_repetition_mode
                ),
                "{}",
                vector.id
            );
            assert_eq!(
                class_of_device.raw(),
                required(vector, "class_of_device", expected.class_of_device),
                "{}",
                vector.id
            );
            assert_eq!(
                clock_offset,
                required(vector, "clock_offset", expected.clock_offset),
                "{}",
                vector.id
            );
            assert_eq!(
                rssi,
                required(vector, "rssi", expected.rssi),
                "{}",
                vector.id
            );
            assert_eq!(
                eir,
                required_bytes(vector, "eir", &expected.eir),
                "{}",
                vector.id
            );
        }
        (
            "PageScanRepetitionModeChange",
            HciEvent::PageScanRepetitionModeChange {
                addr,
                page_scan_repetition_mode,
            },
        ) => {
            assert_eq!(
                addr,
                BdAddr::new(required(vector, "address", expected.address)),
                "{}",
                vector.id
            );
            assert_eq!(
                page_scan_repetition_mode,
                required(
                    vector,
                    "page_scan_repetition_mode",
                    expected.page_scan_repetition_mode
                ),
                "{}",
                vector.id
            );
        }
        (
            "ConnectionComplete",
            HciEvent::ConnectionComplete {
                status,
                handle,
                addr,
                link_type,
                encryption,
            },
        ) => {
            assert_eq!(
                status.raw(),
                required(vector, "status", expected.status),
                "{}",
                vector.id
            );
            assert_eq!(
                handle.raw(),
                required(vector, "handle", expected.handle),
                "{}",
                vector.id
            );
            assert_eq!(
                addr,
                BdAddr::new(required(vector, "address", expected.address)),
                "{}",
                vector.id
            );
            assert_eq!(
                link_type,
                required(vector, "link_type", expected.link_type),
                "{}",
                vector.id
            );
            assert_eq!(
                encryption.is_enabled(),
                required(vector, "encryption_enabled", expected.encryption_enabled),
                "{}",
                vector.id
            );
        }
        (
            "SynchronousConnectionComplete",
            HciEvent::SynchronousConnectionComplete {
                status,
                handle,
                addr,
                link_type,
                transmission_interval,
                retransmission_window,
                rx_packet_length,
                tx_packet_length,
                air_mode,
            },
        ) => {
            assert_eq!(
                status.raw(),
                required(vector, "status", expected.status),
                "{}",
                vector.id
            );
            assert_eq!(
                handle.raw(),
                required(vector, "handle", expected.handle),
                "{}",
                vector.id
            );
            assert_eq!(
                addr,
                BdAddr::new(required(vector, "address", expected.address)),
                "{}",
                vector.id
            );
            assert_eq!(
                link_type,
                required(vector, "link_type", expected.link_type),
                "{}",
                vector.id
            );
            assert_eq!(
                transmission_interval,
                required(
                    vector,
                    "transmission_interval",
                    expected.transmission_interval
                ),
                "{}",
                vector.id
            );
            assert_eq!(
                retransmission_window,
                required(
                    vector,
                    "retransmission_window",
                    expected.retransmission_window
                ),
                "{}",
                vector.id
            );
            assert_eq!(
                rx_packet_length,
                required(vector, "rx_packet_length", expected.rx_packet_length),
                "{}",
                vector.id
            );
            assert_eq!(
                tx_packet_length,
                required(vector, "tx_packet_length", expected.tx_packet_length),
                "{}",
                vector.id
            );
            assert_eq!(
                air_mode,
                required(vector, "air_mode", expected.air_mode),
                "{}",
                vector.id
            );
        }
        (
            "SynchronousConnectionChanged",
            HciEvent::SynchronousConnectionChanged {
                status,
                handle,
                transmission_interval,
                retransmission_window,
                rx_packet_length,
                tx_packet_length,
            },
        ) => {
            assert_eq!(
                status.raw(),
                required(vector, "status", expected.status),
                "{}",
                vector.id
            );
            assert_eq!(
                handle.raw(),
                required(vector, "handle", expected.handle),
                "{}",
                vector.id
            );
            assert_eq!(
                transmission_interval,
                required(
                    vector,
                    "transmission_interval",
                    expected.transmission_interval
                ),
                "{}",
                vector.id
            );
            assert_eq!(
                retransmission_window,
                required(
                    vector,
                    "retransmission_window",
                    expected.retransmission_window
                ),
                "{}",
                vector.id
            );
            assert_eq!(
                rx_packet_length,
                required(vector, "rx_packet_length", expected.rx_packet_length),
                "{}",
                vector.id
            );
            assert_eq!(
                tx_packet_length,
                required(vector, "tx_packet_length", expected.tx_packet_length),
                "{}",
                vector.id
            );
        }
        (
            "ConnectionPacketTypeChanged",
            HciEvent::ConnectionPacketTypeChanged {
                status,
                handle,
                packet_type,
            },
        ) => {
            assert_eq!(
                status.raw(),
                required(vector, "status", expected.status),
                "{}",
                vector.id
            );
            assert_eq!(
                handle.raw(),
                required(vector, "handle", expected.handle),
                "{}",
                vector.id
            );
            assert_eq!(
                packet_type,
                required(vector, "packet_type", expected.packet_type),
                "{}",
                vector.id
            );
        }
        (
            "ConnectionRequest",
            HciEvent::ConnectionRequest {
                addr,
                class_of_device,
                link_type,
            },
        ) => {
            assert_eq!(
                addr,
                BdAddr::new(required(vector, "address", expected.address)),
                "{}",
                vector.id
            );
            assert_eq!(
                class_of_device.raw(),
                required(vector, "class_of_device", expected.class_of_device),
                "{}",
                vector.id
            );
            assert_eq!(
                link_type,
                required(vector, "link_type", expected.link_type),
                "{}",
                vector.id
            );
        }
        (
            "DisconnectionComplete",
            HciEvent::DisconnectionComplete {
                status,
                handle,
                reason,
            },
        ) => {
            assert_eq!(
                status.raw(),
                required(vector, "status", expected.status),
                "{}",
                vector.id
            );
            assert_eq!(
                handle.raw(),
                required(vector, "handle", expected.handle),
                "{}",
                vector.id
            );
            assert_eq!(
                reason.raw(),
                required(vector, "reason", expected.reason),
                "{}",
                vector.id
            );
        }
        ("AuthenticationComplete", HciEvent::AuthenticationComplete { status, handle }) => {
            assert_eq!(
                status.raw(),
                required(vector, "status", expected.status),
                "{}",
                vector.id
            );
            assert_eq!(
                handle.raw(),
                required(vector, "handle", expected.handle),
                "{}",
                vector.id
            );
        }
        (
            "RemoteNameRequestComplete",
            HciEvent::RemoteNameRequestComplete { status, addr, name },
        ) => {
            assert_eq!(
                status.raw(),
                required(vector, "status", expected.status),
                "{}",
                vector.id
            );
            assert_eq!(
                addr,
                BdAddr::new(required(vector, "address", expected.address)),
                "{}",
                vector.id
            );
            assert_eq!(
                name,
                required_bytes(vector, "name", &expected.name),
                "{}",
                vector.id
            );
        }
        (
            "EncryptionChange",
            HciEvent::EncryptionChange {
                status,
                handle,
                encryption,
                key_size,
            },
        ) => {
            assert_eq!(
                status.raw(),
                required(vector, "status", expected.status),
                "{}",
                vector.id
            );
            assert_eq!(
                handle.raw(),
                required(vector, "handle", expected.handle),
                "{}",
                vector.id
            );
            assert_eq!(
                encryption.is_enabled(),
                required(vector, "enabled", expected.enabled),
                "{}",
                vector.id
            );
            assert_eq!(key_size, expected.key_size, "{}", vector.id);
        }
        (
            "ReadRemoteSupportedFeaturesComplete",
            HciEvent::ReadRemoteSupportedFeaturesComplete {
                status,
                handle,
                features,
            },
        ) => {
            assert_eq!(
                status.raw(),
                required(vector, "status", expected.status),
                "{}",
                vector.id
            );
            assert_eq!(
                handle.raw(),
                required(vector, "handle", expected.handle),
                "{}",
                vector.id
            );
            assert_eq!(
                features,
                required(vector, "features", expected.features),
                "{}",
                vector.id
            );
        }
        (
            "ReadRemoteExtendedFeaturesComplete",
            HciEvent::ReadRemoteExtendedFeaturesComplete {
                status,
                handle,
                page_number,
                max_page_number,
                features,
            },
        ) => {
            assert_eq!(
                status.raw(),
                required(vector, "status", expected.status),
                "{}",
                vector.id
            );
            assert_eq!(
                handle.raw(),
                required(vector, "handle", expected.handle),
                "{}",
                vector.id
            );
            assert_eq!(
                page_number,
                required(vector, "page_number", expected.page_number),
                "{}",
                vector.id
            );
            assert_eq!(
                max_page_number,
                required(vector, "max_page_number", expected.max_page_number),
                "{}",
                vector.id
            );
            assert_eq!(
                features,
                required(vector, "features", expected.features),
                "{}",
                vector.id
            );
        }
        (
            "ReadRemoteVersionInformationComplete",
            HciEvent::ReadRemoteVersionInformationComplete {
                status,
                handle,
                version,
                manufacturer,
                subversion,
            },
        ) => {
            assert_eq!(
                status.raw(),
                required(vector, "status", expected.status),
                "{}",
                vector.id
            );
            assert_eq!(
                handle.raw(),
                required(vector, "handle", expected.handle),
                "{}",
                vector.id
            );
            assert_eq!(
                version,
                required(vector, "version", expected.version),
                "{}",
                vector.id
            );
            assert_eq!(
                manufacturer,
                required(vector, "manufacturer", expected.manufacturer),
                "{}",
                vector.id
            );
            assert_eq!(
                subversion,
                required(vector, "subversion", expected.subversion),
                "{}",
                vector.id
            );
        }
        (
            "RoleChange",
            HciEvent::RoleChange {
                status,
                addr,
                new_role,
            },
        ) => {
            assert_eq!(
                status.raw(),
                required(vector, "status", expected.status),
                "{}",
                vector.id
            );
            assert_eq!(
                addr,
                BdAddr::new(required(vector, "address", expected.address)),
                "{}",
                vector.id
            );
            assert_eq!(
                new_role.to_hci(),
                required(vector, "role", expected.role),
                "{}",
                vector.id
            );
        }
        (
            "CommandComplete",
            HciEvent::CommandComplete {
                num_hci_command_packets,
                opcode,
                return_params,
            },
        ) => {
            assert_eq!(
                num_hci_command_packets,
                required(
                    vector,
                    "num_hci_command_packets",
                    expected.num_hci_command_packets
                ),
                "{}",
                vector.id
            );
            assert_eq!(
                opcode,
                required(vector, "opcode", expected.opcode),
                "{}",
                vector.id
            );
            assert_eq!(
                return_params,
                required_bytes(vector, "return_params", &expected.return_params),
                "{}",
                vector.id
            );
        }
        (
            "CommandStatus",
            HciEvent::CommandStatus {
                status,
                num_hci_command_packets,
                opcode,
            },
        ) => {
            assert_eq!(
                status.raw(),
                required(vector, "status", expected.status),
                "{}",
                vector.id
            );
            assert_eq!(
                num_hci_command_packets,
                required(
                    vector,
                    "num_hci_command_packets",
                    expected.num_hci_command_packets
                ),
                "{}",
                vector.id
            );
            assert_eq!(
                opcode,
                required(vector, "opcode", expected.opcode),
                "{}",
                vector.id
            );
        }
        ("NumberOfCompletedPackets", HciEvent::NumberOfCompletedPackets { handles }) => {
            let actual: Vec<(u16, u16)> = handles
                .map(|(handle, count)| (handle.raw(), count))
                .collect();
            let expected = expected
                .handles
                .as_deref()
                .unwrap_or_else(|| panic!("vector {} is missing `handles`", vector.id));
            let expected: Vec<(u16, u16)> = expected
                .iter()
                .map(|entry| (entry.handle, entry.count))
                .collect();
            assert_eq!(actual, expected, "{}", vector.id);
        }
        ("LinkKeyRequest", HciEvent::LinkKeyRequest { addr })
        | ("PinCodeRequest", HciEvent::PinCodeRequest { addr })
        | ("IoCapabilityRequest", HciEvent::IoCapabilityRequest { addr })
        | ("UserPasskeyRequest", HciEvent::UserPasskeyRequest { addr })
        | ("RemoteOobDataRequest", HciEvent::RemoteOobDataRequest { addr }) => {
            assert_eq!(
                addr,
                BdAddr::new(required(vector, "address", expected.address)),
                "{}",
                vector.id
            );
        }
        (
            "LinkKeyNotification",
            HciEvent::LinkKeyNotification {
                addr,
                key,
                key_type,
            },
        ) => {
            assert_eq!(
                addr,
                BdAddr::new(required(vector, "address", expected.address)),
                "{}",
                vector.id
            );
            assert_eq!(
                key.as_bytes(),
                &required(vector, "key", expected.key),
                "{}",
                vector.id
            );
            assert_eq!(
                key_type.to_hci(),
                required(vector, "key_type", expected.key_type),
                "{}",
                vector.id
            );
        }
        (
            "IoCapabilityResponse",
            HciEvent::IoCapabilityResponse {
                addr,
                io_capability,
                oob_data_present,
                authentication_requirements,
            },
        ) => {
            assert_eq!(
                addr,
                BdAddr::new(required(vector, "address", expected.address)),
                "{}",
                vector.id
            );
            assert_eq!(
                io_capability,
                required(vector, "io_capability", expected.io_capability),
                "{}",
                vector.id
            );
            assert_eq!(
                oob_data_present,
                required(vector, "oob_data_present", expected.oob_data_present),
                "{}",
                vector.id
            );
            assert_eq!(
                authentication_requirements.raw(),
                required(
                    vector,
                    "authentication_requirements",
                    expected.authentication_requirements
                ),
                "{}",
                vector.id
            );
        }
        (
            "UserConfirmationRequest",
            HciEvent::UserConfirmationRequest {
                addr,
                numeric_value,
            },
        ) => {
            assert_eq!(
                addr,
                BdAddr::new(required(vector, "address", expected.address)),
                "{}",
                vector.id
            );
            assert_eq!(
                numeric_value,
                required(vector, "numeric_value", expected.numeric_value),
                "{}",
                vector.id
            );
        }
        ("UserPasskeyNotification", HciEvent::UserPasskeyNotification { addr, passkey }) => {
            assert_eq!(
                addr,
                BdAddr::new(required(vector, "address", expected.address)),
                "{}",
                vector.id
            );
            assert_eq!(
                passkey,
                required(vector, "passkey", expected.passkey),
                "{}",
                vector.id
            );
        }
        ("SimplePairingComplete", HciEvent::SimplePairingComplete { status, addr }) => {
            assert_eq!(
                status.raw(),
                required(vector, "status", expected.status),
                "{}",
                vector.id
            );
            assert_eq!(
                addr,
                BdAddr::new(required(vector, "address", expected.address)),
                "{}",
                vector.id
            );
        }
        (
            "KeypressNotification",
            HciEvent::KeypressNotification {
                addr,
                notification_type,
            },
        ) => {
            assert_eq!(
                addr,
                BdAddr::new(required(vector, "address", expected.address)),
                "{}",
                vector.id
            );
            assert_eq!(
                notification_type,
                required(vector, "notification_type", expected.notification_type),
                "{}",
                vector.id
            );
        }
        ("HardwareError", HciEvent::HardwareError { code }) => {
            assert_eq!(
                code,
                required(vector, "error_code", expected.error_code),
                "{}",
                vector.id
            );
        }
        ("DataBufferOverflow", HciEvent::DataBufferOverflow { link_type }) => {
            assert_eq!(
                link_type,
                required(vector, "link_type", expected.link_type),
                "{}",
                vector.id
            );
        }
        ("FlushOccurred", HciEvent::FlushOccurred { handle }) => {
            assert_eq!(
                handle.raw(),
                required(vector, "handle", expected.handle),
                "{}",
                vector.id
            );
        }
        (tag, _) => panic!(
            "vector {}: tag `{tag}` does not match the parsed event variant",
            vector.id
        ),
    }
}

#[test]
fn event_vectors_match_reference_decoding() {
    let corpus = load().expect("embedded HCI event vectors must validate");
    assert!(!corpus.hci_events.is_empty());

    for vector in &corpus.hci_events {
        match &vector.outcome {
            EventOutcome::Parsed(expected) => assert_event(vector, expected),
            EventOutcome::Ignored => {
                assert_eq!(
                    hci::event::parse(vector.code, &vector.params),
                    Ok(None),
                    "{}",
                    vector.id
                );
            }
            EventOutcome::Malformed => {
                assert_eq!(
                    hci::event::parse(vector.code, &vector.params),
                    Err(Error::Malformed),
                    "{}",
                    vector.id
                );
            }
        }
    }
}

#[test]
fn event_vectors_cover_every_event_variant() {
    let corpus = load().expect("embedded HCI event vectors must validate");
    let actual: BTreeSet<&str> = corpus
        .hci_events
        .iter()
        .filter(|vector| !matches!(&vector.outcome, EventOutcome::Ignored))
        .map(|vector| vector.event.as_str())
        .collect();
    let expected = support::source_inventory::hci_event_variants();

    for variant in &expected {
        assert!(
            actual.contains(*variant),
            "no decode vector covers `HciEvent::{variant}`"
        );
    }
    assert_eq!(
        actual.len(),
        expected.len(),
        "the corpus contains unknown or duplicate event tags"
    );
}

#[test]
fn acl_header_vectors_match_reference_encoding() {
    let corpus = load().expect("embedded ACL vectors must validate");
    assert!(!corpus.acl_headers.is_empty());

    for vector in &corpus.acl_headers {
        let handle = ConnHandle::new(vector.handle).unwrap_or_else(|| {
            panic!(
                "vector {}: handle is outside the valid 0x0000..=0x0EFF range",
                vector.id
            )
        });
        let bc = bc_flag(vector.bc);
        assert!(
            !bc.is_reserved(),
            "{}: header encode vectors must use a valid broadcast flag",
            vector.id
        );
        let header = AclHeader::new(handle, pb_flag(vector.pb), bc);
        let mut out = [0u8; 4];
        header
            .write(&mut out, vector.data_len)
            .expect("header buffer");
        assert_eq!(&out[..], vector.packet.as_slice(), "{}", vector.id);

        let raw = u16::from_le_bytes([vector.packet[0], vector.packet[1]]);
        assert_eq!(header.to_raw(), Ok(raw), "{}", vector.id);
        // `Complete` is a host-side convenience that is written as
        // `FirstNonFlushable` for point-to-point links and `FirstFlushable`
        // for active-peripheral broadcast, so compare the re-encoded wire
        // value for that case.
        let decoded = AclHeader::from_raw(raw);
        assert_eq!(decoded.to_raw(), Ok(raw), "{}", vector.id);
        if header.pb != PbFlag::Complete {
            assert_eq!(decoded, header, "{}", vector.id);
        } else {
            let expected_pb = if header.bc == BroadcastFlag::ActivePeripheral {
                PbFlag::FirstFlushable
            } else {
                PbFlag::FirstNonFlushable
            };
            assert_eq!(decoded.pb, expected_pb, "{}", vector.id);
            assert_eq!(decoded.bc, header.bc, "{}", vector.id);
        }
    }
}

#[test]
fn acl_packet_vectors_match_reference_decoding() {
    let corpus = load().expect("embedded ACL vectors must validate");
    assert!(!corpus.acl_packets.is_empty());

    for vector in &corpus.acl_packets {
        match &vector.outcome {
            AclOutcome::Parsed(expected) => {
                let parsed = AclPacket::parse(&vector.packet)
                    .unwrap_or_else(|error| panic!("{}: parse failed: {error:?}", vector.id));
                assert_eq!(parsed.header.handle.raw(), expected.handle, "{}", vector.id);
                assert_eq!(
                    parsed.header.pb,
                    decoded_pb_flag(expected.pb),
                    "{}",
                    vector.id
                );
                assert_eq!(parsed.header.bc, bc_flag(expected.bc), "{}", vector.id);
                assert_eq!(parsed.data, expected.data.as_slice(), "{}", vector.id);
            }
            AclOutcome::Malformed => {
                assert_eq!(
                    AclPacket::parse(&vector.packet),
                    Err(Error::Malformed),
                    "{}",
                    vector.id
                );
            }
        }
    }
}
