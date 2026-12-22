//! Golden AVDTP codec vectors.
//!
//! The corpus is independent from the profile crate: it is loaded by
//! `bt-classic-test-vectors`, and the assertions below drive the public
//! `bt-classic-a2dp::avdtp` codecs.

use bt_classic_a2dp::avdtp::signal::{
    self, Body, Header, MessageType, PacketType, RejectBody, SeidList, SignalId,
};
use bt_classic_a2dp::avdtp::{MediaType, SepInfo, SepType};
use bt_classic_test_vectors::{
    AvdtpBodyExpect, AvdtpDecodeOutcome, AvdtpMessageType, AvdtpPacketType, AvdtpSignal,
};

fn packet_type(value: AvdtpPacketType) -> PacketType {
    match value {
        AvdtpPacketType::Single => PacketType::Single,
        AvdtpPacketType::Start => PacketType::Start,
        AvdtpPacketType::Continue => PacketType::Continue,
        AvdtpPacketType::End => PacketType::End,
    }
}

fn message_type(value: AvdtpMessageType) -> MessageType {
    match value {
        AvdtpMessageType::Command => MessageType::Command,
        AvdtpMessageType::GeneralReject => MessageType::GeneralReject,
        AvdtpMessageType::Accept => MessageType::Accept,
        AvdtpMessageType::Reject => MessageType::Reject,
    }
}

fn signal_id(value: AvdtpSignal) -> SignalId {
    SignalId::from_raw(value.as_raw())
}

fn expected_body(
    signal_id: SignalId,
    message_type: MessageType,
    parameters: &AvdtpBodyExpect,
) -> Body<'_> {
    if message_type == MessageType::Reject {
        return Body::Reject(RejectBody::for_signal(
            signal_id,
            parameters.error.unwrap_or_default(),
        ));
    }
    if message_type == MessageType::GeneralReject {
        return Body::InvalidSignal(SignalId::from_raw(
            parameters.invalid_signal.unwrap_or_default(),
        ));
    }
    match message_type {
        MessageType::Command => match signal_id {
            SignalId::Discover => Body::Empty,
            SignalId::Start | SignalId::Suspend => Body::Seids(
                SeidList::new(&[parameters.acp_seid.unwrap_or_default()])
                    .expect("valid SEID in vector"),
            ),
            SignalId::GetCapabilities
            | SignalId::GetAllCapabilities
            | SignalId::GetConfiguration
            | SignalId::Open
            | SignalId::Close
            | SignalId::Abort => Body::Seid(parameters.acp_seid.unwrap_or_default()),
            SignalId::SetConfiguration => Body::Configuration {
                acp_seid: parameters.acp_seid.unwrap_or_default(),
                int_seid: parameters.int_seid,
                capabilities: parameters.capabilities.as_deref().unwrap_or_default(),
            },
            SignalId::Reconfigure => Body::Configuration {
                acp_seid: parameters.acp_seid.unwrap_or_default(),
                int_seid: None,
                capabilities: parameters.capabilities.as_deref().unwrap_or_default(),
            },
            SignalId::SecurityControl => Body::Security {
                acp_seid: parameters.acp_seid.unwrap_or_default(),
                data: parameters.data.as_deref().unwrap_or_default(),
            },
            SignalId::DelayReporting => Body::Delay {
                acp_seid: parameters.acp_seid.unwrap_or_default(),
                delay: parameters.delay.unwrap_or_default(),
            },
            SignalId::Unknown(_) => Body::Empty,
        },
        MessageType::Accept => match signal_id {
            SignalId::Discover => Body::Discover(parameters.data.as_deref().unwrap_or_default()),
            SignalId::GetCapabilities | SignalId::GetAllCapabilities => {
                Body::Capabilities(parameters.data.as_deref().unwrap_or_default())
            }
            SignalId::GetConfiguration => {
                Body::Capabilities(parameters.capabilities.as_deref().unwrap_or_default())
            }
            _ => Body::Empty,
        },
        MessageType::GeneralReject | MessageType::Reject => unreachable!(),
    }
}

#[test]
fn signal_encode_vectors() {
    let corpus = bt_classic_test_vectors::load().expect("corpus loads");
    assert!(!corpus.avdtp_signal_encode.is_empty());
    for vector in &corpus.avdtp_signal_encode {
        let header = Header::new(
            vector.transaction,
            packet_type(vector.packet_type),
            message_type(vector.message_type),
        )
        .expect("valid transaction label");
        let signal = vector.signal.map(SignalId::from_raw);
        // The Start header carries the total number of signal packets in the
        // fragmented message. It is part of the committed `packet`, so use it
        // as the encoder input rather than assuming a single-packet message.
        let num_packets = match vector.packet_type {
            AvdtpPacketType::Start => *vector.packet.get(1).unwrap_or(&1),
            _ => 0,
        };
        let mut buffer = [0u8; 512];
        let len = signal::encode(&mut buffer, header, signal, num_packets, &vector.data)
            .unwrap_or_else(|error| panic!("{}: {error:?}", vector.id));
        assert_eq!(
            &buffer[..len],
            &vector.packet[..],
            "{} packet mismatch",
            vector.id
        );
    }
}

#[test]
fn signal_decode_vectors() {
    let corpus = bt_classic_test_vectors::load().expect("corpus loads");
    assert!(!corpus.avdtp_signal_decode.is_empty());
    for vector in &corpus.avdtp_signal_decode {
        match &vector.outcome {
            AvdtpDecodeOutcome::Parsed(expect) => {
                let decoded = signal::decode(&vector.packet)
                    .unwrap_or_else(|error| panic!("{}: {error:?}", vector.id));
                assert_eq!(decoded.transaction, expect.transaction, "{}", vector.id);
                assert_eq!(
                    decoded.packet_type,
                    packet_type(expect.packet_type),
                    "{}",
                    vector.id
                );
                assert_eq!(
                    decoded.message_type,
                    message_type(expect.message_type),
                    "{}",
                    vector.id
                );
                assert_eq!(
                    decoded.signal.map(SignalId::as_raw),
                    expect.signal,
                    "{}",
                    vector.id
                );
                assert_eq!(decoded.data, &expect.data[..], "{}", vector.id);
                assert_eq!(
                    decoded.num_packets, expect.num_signal_structures,
                    "{}",
                    vector.id
                );
            }
            AvdtpDecodeOutcome::Malformed => {
                assert!(
                    signal::decode(&vector.packet).is_err(),
                    "{} should be malformed",
                    vector.id
                );
            }
        }
    }
}

#[test]
fn capability_vectors() {
    let corpus = bt_classic_test_vectors::load().expect("corpus loads");
    assert!(!corpus.avdtp_capabilities.is_empty());
    for vector in &corpus.avdtp_capabilities {
        match &vector.capabilities {
            Some(expect) => {
                assert!(
                    signal::validate_capabilities(&vector.bytes).is_ok(),
                    "{}",
                    vector.id
                );
                let parsed: Vec<_> = signal::capabilities(&vector.bytes)
                    .map(|capability| capability.expect("valid capability"))
                    .collect();
                assert_eq!(parsed.len(), expect.len(), "{}", vector.id);
                for (parsed, expect) in parsed.iter().zip(expect) {
                    assert_eq!(parsed.category, expect.category, "{}", vector.id);
                    assert_eq!(parsed.data, &expect.data[..], "{}", vector.id);
                }
            }
            None => {
                let mut invalid = signal::validate_capabilities(&vector.bytes).is_err();
                if !invalid {
                    // A list can be structurally valid but contain a reserved
                    // category; the iterator reports it as an error.
                    for capability in signal::capabilities(&vector.bytes) {
                        if capability.is_err() {
                            invalid = true;
                            break;
                        }
                    }
                }
                assert!(invalid, "{} should be malformed", vector.id);
            }
        }
    }
}

#[test]
fn signal_data_vectors() {
    let corpus = bt_classic_test_vectors::load().expect("corpus loads");
    assert!(!corpus.avdtp_signal_data.is_empty());
    for vector in &corpus.avdtp_signal_data {
        let signal = signal_id(vector.signal);
        let message_type = message_type(vector.message_type);
        let expected = expected_body(signal, message_type, &vector.parameters);
        let mut buffer = [0u8; 512];
        let len = signal::encode_body(&mut buffer, expected)
            .unwrap_or_else(|error| panic!("{}: {error:?}", vector.id));
        assert_eq!(
            &buffer[..len],
            &vector.bytes[..],
            "{} body mismatch",
            vector.id
        );

        let decoded = signal::decode_body(signal, message_type, &vector.bytes)
            .unwrap_or_else(|error| panic!("{}: {error:?}", vector.id));
        assert_eq!(decoded, expected, "{} decoded body mismatch", vector.id);
    }
}

#[test]
fn sep_info_vectors() {
    let corpus = bt_classic_test_vectors::load().expect("corpus loads");
    assert!(!corpus.avdtp_sep_info.is_empty());
    for vector in &corpus.avdtp_sep_info {
        let media_type = match vector.media_type {
            bt_classic_test_vectors::AvdtpMediaType::Audio => MediaType::Audio,
            bt_classic_test_vectors::AvdtpMediaType::Video => MediaType::Video,
            bt_classic_test_vectors::AvdtpMediaType::Multimedia => MediaType::Multimedia,
        };
        let tsep = match vector.tsep {
            bt_classic_test_vectors::AvdtpSepType::Source => SepType::Source,
            bt_classic_test_vectors::AvdtpSepType::Sink => SepType::Sink,
        };
        let info = SepInfo {
            seid: vector.seid,
            in_use: vector.in_use,
            media_type,
            tsep,
        };
        assert_eq!(info.encode().as_slice(), &vector.bytes[..], "{}", vector.id);
        assert_eq!(
            SepInfo::decode(&vector.bytes).unwrap(),
            info,
            "{}",
            vector.id
        );
    }
}
