//! Golden RTP and A2DP SDP vectors.

use bt_classic_a2dp::{rtp, sdp};
use bt_classic_core::{Value, sdp::PROTOCOL_DESCRIPTOR_LIST};
use bt_classic_test_vectors::{A2dpRole, RtpDecodeOutcome, load};
use bt_core::{Uuid, well_known};

#[test]
fn rtp_header_vectors() {
    let corpus = load().expect("corpus loads");
    assert!(!corpus.rtp_headers.is_empty());

    for vector in &corpus.rtp_headers {
        let header = rtp::Header {
            marker: vector.header.marker,
            payload_type: vector.header.payload_type,
            sequence: vector.header.sequence,
            timestamp: vector.header.timestamp,
            ssrc: vector.header.ssrc,
        };
        let mut bytes = [0u8; 12];
        let len = header
            .encode(&mut bytes)
            .unwrap_or_else(|error| panic!("{}: {error:?}", vector.id));
        assert_eq!(&bytes[..len], &vector.packet[..12], "{}", vector.id);

        if let (Some(frame_count), Some(frames)) = (vector.frame_count, &vector.frames) {
            let mut packet = Vec::new();
            packet.extend_from_slice(&bytes[..len]);
            packet.push(frame_count);
            packet.extend_from_slice(frames);
            assert_eq!(packet, vector.packet, "{}", vector.id);

            let parsed = rtp::Packet::parse(&vector.packet)
                .unwrap_or_else(|error| panic!("{}: {error:?}", vector.id));
            assert_eq!(parsed.header, header, "{}", vector.id);
            let media = rtp::MediaPayload::parse(parsed.payload)
                .unwrap_or_else(|error| panic!("{}: {error:?}", vector.id));
            assert_eq!(media.frame_count, frame_count, "{}", vector.id);
            assert_eq!(media.data, &frames[..], "{}", vector.id);
        }
    }
}

#[test]
fn rtp_decode_vectors() {
    let corpus = load().expect("corpus loads");
    assert!(!corpus.rtp_decode.is_empty());

    for vector in &corpus.rtp_decode {
        match vector.outcome {
            RtpDecodeOutcome::Parsed(expected) => {
                let header = rtp::Header::decode(&vector.packet)
                    .unwrap_or_else(|error| panic!("{}: {error:?}", vector.id));
                assert_eq!(header.marker, expected.marker, "{}", vector.id);
                assert_eq!(header.payload_type, expected.payload_type, "{}", vector.id);
                assert_eq!(header.sequence, expected.sequence, "{}", vector.id);
                assert_eq!(header.timestamp, expected.timestamp, "{}", vector.id);
                assert_eq!(header.ssrc, expected.ssrc, "{}", vector.id);
                assert!(rtp::Packet::parse(&vector.packet).is_ok(), "{}", vector.id);
            }
            RtpDecodeOutcome::Malformed => {
                assert!(
                    rtp::Header::decode(&vector.packet).is_err(),
                    "{} should be malformed",
                    vector.id
                );
            }
        }
    }
}

fn class_ids(record: &bt_classic_core::ServiceRecord) -> Vec<u16> {
    record
        .attributes
        .iter()
        .find(|attribute| attribute.id == bt_classic_core::sdp::SERVICE_CLASS_ID_LIST)
        .and_then(|attribute| match attribute.value {
            Value::Sequence(values) => Some(values),
            _ => None,
        })
        .into_iter()
        .flatten()
        .filter_map(|value| match value {
            Value::Uuid(Uuid::Uuid16(uuid)) => Some(*uuid),
            _ => None,
        })
        .collect()
}

#[test]
fn encoded_protocol_parameters_keep_their_profile_widths() {
    for record in [&sdp::AUDIO_SOURCE_RECORD, &sdp::AUDIO_SINK_RECORD] {
        let protocol_descriptors = record
            .attributes
            .iter()
            .find(|attribute| attribute.id == PROTOCOL_DESCRIPTOR_LIST)
            .and_then(|attribute| match attribute.value {
                Value::Sequence(values) => Some(values),
                _ => None,
            })
            .expect("protocol descriptor list");

        let Value::Sequence(l2cap) = protocol_descriptors[0] else {
            panic!("L2CAP descriptor is not a sequence");
        };
        assert_eq!(l2cap[1].encoded_len(), 3, "L2CAP PSM is not a uint16");
        let mut bytes = [0u8; 8];
        let len = l2cap[1].encode(&mut bytes).unwrap();
        assert_eq!(&bytes[..len], &[0x09, 0x00, 0x19]);

        let Value::Sequence(avdtp) = protocol_descriptors[1] else {
            panic!("AVDTP descriptor is not a sequence");
        };
        assert_eq!(avdtp[1].encoded_len(), 3, "AVDTP version is not a uint16");
        let len = avdtp[1].encode(&mut bytes).unwrap();
        assert_eq!(&bytes[..len], &[0x09, 0x01, 0x03]);

        let features = record
            .attributes
            .iter()
            .find(|attribute| attribute.id == sdp::SUPPORTED_FEATURES)
            .expect("supported features");
        assert_eq!(features.value.encoded_len(), 3, "features are not a uint16");
    }
}

#[test]
fn a2dp_sdp_vectors() {
    let corpus = load().expect("corpus loads");
    assert!(!corpus.a2dp_sdp.is_empty());

    for vector in &corpus.a2dp_sdp {
        let record = match vector.role {
            A2dpRole::Source => &sdp::AUDIO_SOURCE_RECORD,
            A2dpRole::Sink => &sdp::AUDIO_SINK_RECORD,
        };
        let info =
            sdp::inspect_record(record).unwrap_or_else(|error| panic!("{}: {error:?}", vector.id));
        assert_eq!(record.handle, vector.handle, "{}", vector.id);
        assert_eq!(info.features, vector.features, "{}", vector.id);
        assert_eq!(
            info.profile_version, vector.profile_version,
            "{}",
            vector.id
        );
        assert_eq!(info.avdtp_psm, vector.avdtp_psm, "{}", vector.id);
        match vector.role {
            A2dpRole::Source => assert!(info.source && !info.sink, "{}", vector.id),
            A2dpRole::Sink => assert!(info.sink && !info.source, "{}", vector.id),
        }

        let classes = class_ids(record);
        for expected in &vector.service_class_ids {
            assert!(
                classes.iter().any(|uuid| {
                    let uuid = Uuid::Uuid16(*uuid);
                    uuid == Uuid::Uuid16(*expected)
                }),
                "{} is missing service class {expected:#06x}",
                vector.id
            );
        }
        assert!(
            classes.iter().any(|uuid| {
                Uuid::Uuid16(*uuid).matches(well_known::A2DP_SOURCE)
                    || Uuid::Uuid16(*uuid).matches(well_known::A2DP_SINK)
            }),
            "{} is missing the A2DP role",
            vector.id
        );
    }
}
