//! Corpus metadata and schema tests.
//!
//! These tests run in CI via `cargo test -p bt-classic-test-vectors` and again
//! as part of the workspace test command. The loader validates the schema; this
//! file checks that the corpus actually contains every family.

use std::collections::{BTreeSet, HashSet};

use bt_classic_test_vectors::{
    AvdtpDecodeOutcome, AvdtpMediaType, AvdtpMessageType, AvdtpPacketType, AvdtpSepType, BcName,
    EventOutcome, L2capConfigOutcome, L2capDecodeOutcome, L2capFrameControl, L2capFrameOutcome,
    L2capSar, PbName, ProfileKind, RfcommFrameOutcome, RfcommMccOutcome, load,
};

#[test]
fn embedded_corpus_loads() {
    let corpus = load().expect("embedded corpus must satisfy the loader schema");
    assert!(!corpus.hci_commands.is_empty());
    assert!(!corpus.hci_events.is_empty());
    assert!(!corpus.acl_headers.is_empty());
    assert!(!corpus.acl_packets.is_empty());
    assert!(!corpus.eir.is_empty());
    assert!(!corpus.l2cap_signal_encode.is_empty());
    assert!(!corpus.l2cap_signal_decode.is_empty());
    assert!(!corpus.l2cap_config.is_empty());
    assert!(!corpus.l2cap_frames.is_empty());
    assert!(!corpus.l2cap_stack.is_empty());
    assert!(!corpus.sdp_elements.is_empty());
    assert!(!corpus.sdp_requests.is_empty());
    assert!(!corpus.sdp_responses.is_empty());
    assert!(!corpus.sdp_server.is_empty());
    assert!(!corpus.avdtp_signal_encode.is_empty());
    assert!(!corpus.avdtp_signal_decode.is_empty());
    assert!(!corpus.avdtp_capabilities.is_empty());
    assert!(!corpus.avdtp_signal_data.is_empty());
    assert!(!corpus.avdtp_sep_info.is_empty());
    assert!(!corpus.sbc_capabilities.is_empty());
    assert!(!corpus.sbc_configs.is_empty());
    assert!(!corpus.sbc_frames.is_empty());
    assert!(!corpus.rtp_headers.is_empty());
    assert!(!corpus.rtp_decode.is_empty());
    assert!(!corpus.a2dp_sdp.is_empty());
    assert!(!corpus.eir_encode.is_empty());
    assert!(!corpus.profile_sdp.is_empty());
    assert!(!corpus.profile_uuids.is_empty());
}

#[test]
fn every_vector_records_provenance() {
    let corpus = load().expect("embedded corpus must validate");
    for vector in &corpus.hci_commands {
        assert!(!vector.source.trim().is_empty(), "{}", vector.id);
        assert!(!vector.description.trim().is_empty(), "{}", vector.id);
    }
    for vector in &corpus.hci_events {
        assert!(!vector.source.trim().is_empty(), "{}", vector.id);
        assert!(!vector.description.trim().is_empty(), "{}", vector.id);
    }
    for vector in &corpus.acl_headers {
        assert!(!vector.source.trim().is_empty(), "{}", vector.id);
        assert!(!vector.description.trim().is_empty(), "{}", vector.id);
    }
    for vector in &corpus.acl_packets {
        assert!(!vector.source.trim().is_empty(), "{}", vector.id);
        assert!(!vector.description.trim().is_empty(), "{}", vector.id);
    }
    for vector in &corpus.eir {
        assert!(!vector.source.trim().is_empty(), "{}", vector.id);
        assert!(!vector.description.trim().is_empty(), "{}", vector.id);
    }
    for vector in &corpus.l2cap_signal_encode {
        assert!(!vector.source.trim().is_empty(), "{}", vector.id);
        assert!(!vector.description.trim().is_empty(), "{}", vector.id);
    }
    for vector in &corpus.l2cap_signal_decode {
        assert!(!vector.source.trim().is_empty(), "{}", vector.id);
        assert!(!vector.description.trim().is_empty(), "{}", vector.id);
    }
    for vector in &corpus.l2cap_config {
        assert!(!vector.source.trim().is_empty(), "{}", vector.id);
        assert!(!vector.description.trim().is_empty(), "{}", vector.id);
    }
    for vector in &corpus.l2cap_frames {
        assert!(!vector.source.trim().is_empty(), "{}", vector.id);
        assert!(!vector.description.trim().is_empty(), "{}", vector.id);
    }
    for vector in &corpus.l2cap_stack {
        assert!(!vector.source.trim().is_empty(), "{}", vector.id);
        assert!(!vector.description.trim().is_empty(), "{}", vector.id);
    }
    for vector in &corpus.sdp_elements {
        assert!(!vector.source.trim().is_empty(), "{}", vector.id);
        assert!(!vector.description.trim().is_empty(), "{}", vector.id);
    }
    for vector in &corpus.sdp_requests {
        assert!(!vector.source.trim().is_empty(), "{}", vector.id);
        assert!(!vector.description.trim().is_empty(), "{}", vector.id);
    }
    for vector in &corpus.sdp_responses {
        assert!(!vector.source.trim().is_empty(), "{}", vector.id);
        assert!(!vector.description.trim().is_empty(), "{}", vector.id);
    }
    for vector in &corpus.sdp_server {
        assert!(!vector.source.trim().is_empty(), "{}", vector.id);
        assert!(!vector.description.trim().is_empty(), "{}", vector.id);
    }
    for vector in &corpus.avdtp_signal_encode {
        assert!(!vector.source.trim().is_empty(), "{}", vector.id);
        assert!(!vector.description.trim().is_empty(), "{}", vector.id);
    }
    for vector in &corpus.avdtp_signal_decode {
        assert!(!vector.source.trim().is_empty(), "{}", vector.id);
        assert!(!vector.description.trim().is_empty(), "{}", vector.id);
    }
    for vector in &corpus.avdtp_capabilities {
        assert!(!vector.source.trim().is_empty(), "{}", vector.id);
        assert!(!vector.description.trim().is_empty(), "{}", vector.id);
    }
    for vector in &corpus.avdtp_signal_data {
        assert!(!vector.source.trim().is_empty(), "{}", vector.id);
        assert!(!vector.description.trim().is_empty(), "{}", vector.id);
    }
    for vector in &corpus.avdtp_sep_info {
        assert!(!vector.source.trim().is_empty(), "{}", vector.id);
        assert!(!vector.description.trim().is_empty(), "{}", vector.id);
    }
    for vector in &corpus.sbc_capabilities {
        assert!(!vector.source.trim().is_empty(), "{}", vector.id);
        assert!(!vector.description.trim().is_empty(), "{}", vector.id);
    }
    for vector in &corpus.sbc_configs {
        assert!(!vector.source.trim().is_empty(), "{}", vector.id);
        assert!(!vector.description.trim().is_empty(), "{}", vector.id);
    }
    for vector in &corpus.sbc_frames {
        assert!(!vector.source.trim().is_empty(), "{}", vector.id);
        assert!(!vector.description.trim().is_empty(), "{}", vector.id);
    }
    for vector in &corpus.rtp_headers {
        assert!(!vector.source.trim().is_empty(), "{}", vector.id);
        assert!(!vector.description.trim().is_empty(), "{}", vector.id);
    }
    for vector in &corpus.rtp_decode {
        assert!(!vector.source.trim().is_empty(), "{}", vector.id);
        assert!(!vector.description.trim().is_empty(), "{}", vector.id);
    }
    for vector in &corpus.a2dp_sdp {
        assert!(!vector.source.trim().is_empty(), "{}", vector.id);
        assert!(!vector.description.trim().is_empty(), "{}", vector.id);
    }
    for vector in &corpus.eir_encode {
        assert!(!vector.source.trim().is_empty(), "{}", vector.id);
        assert!(!vector.description.trim().is_empty(), "{}", vector.id);
    }
    for vector in &corpus.profile_sdp {
        assert!(!vector.source.trim().is_empty(), "{}", vector.id);
        assert!(!vector.description.trim().is_empty(), "{}", vector.id);
    }
    for vector in &corpus.profile_uuids {
        assert!(!vector.source.trim().is_empty(), "{}", vector.id);
        assert!(!vector.description.trim().is_empty(), "{}", vector.id);
    }
    for vector in &corpus.rfcomm_frames {
        assert!(!vector.source.trim().is_empty(), "{}", vector.id);
        assert!(!vector.description.trim().is_empty(), "{}", vector.id);
    }
    for vector in &corpus.rfcomm_mcc {
        assert!(!vector.source.trim().is_empty(), "{}", vector.id);
        assert!(!vector.description.trim().is_empty(), "{}", vector.id);
    }
}

#[test]
fn command_tags_are_unique_and_opcodes_are_unique() {
    let corpus = load().expect("embedded corpus must validate");
    let tags: BTreeSet<&str> = corpus
        .hci_commands
        .iter()
        .map(|vector| vector.command.as_str())
        .collect();
    let opcodes: BTreeSet<u16> = corpus
        .hci_commands
        .iter()
        .map(|vector| vector.opcode)
        .collect();
    assert_eq!(tags.len(), corpus.hci_commands.len());
    assert_eq!(opcodes.len(), corpus.hci_commands.len());
}

#[test]
fn event_corpus_has_positive_and_negative_cases() {
    let corpus = load().expect("embedded corpus must validate");
    assert!(
        corpus
            .hci_events
            .iter()
            .any(|vector| matches!(&vector.outcome, EventOutcome::Parsed(_)))
    );
    assert!(
        corpus
            .hci_events
            .iter()
            .any(|vector| matches!(&vector.outcome, EventOutcome::Malformed))
    );
    assert!(
        corpus
            .hci_events
            .iter()
            .any(|vector| matches!(&vector.outcome, EventOutcome::Ignored))
    );
}

#[test]
fn acl_vectors_cover_every_flag_value() {
    let corpus = load().expect("embedded corpus must validate");
    let pb: BTreeSet<PbName> = corpus.acl_headers.iter().map(|vector| vector.pb).collect();
    let bc: BTreeSet<BcName> = corpus.acl_headers.iter().map(|vector| vector.bc).collect();
    assert_eq!(pb.len(), 4);
    assert_eq!(bc.len(), 4);
}

#[test]
fn l2cap_signaling_vectors_cover_every_command_code() {
    let corpus = load().expect("embedded corpus must validate");
    let codes: BTreeSet<u8> = corpus
        .l2cap_signal_encode
        .iter()
        .map(|vector| vector.code)
        .collect();
    assert_eq!(codes, (0x01..=0x0b).collect());

    assert!(
        corpus
            .l2cap_signal_decode
            .iter()
            .any(|vector| matches!(&vector.outcome, L2capDecodeOutcome::Parsed(_)))
    );
    assert!(
        corpus
            .l2cap_signal_decode
            .iter()
            .any(|vector| matches!(&vector.outcome, L2capDecodeOutcome::Malformed))
    );
    assert!(
        corpus
            .l2cap_config
            .iter()
            .any(|vector| matches!(&vector.outcome, L2capConfigOutcome::Parsed { .. }))
    );
    assert!(
        corpus
            .l2cap_config
            .iter()
            .any(|vector| matches!(&vector.outcome, L2capConfigOutcome::Malformed))
    );
    assert!(
        corpus
            .l2cap_stack
            .iter()
            .any(|vector| vector.expect.malformed)
    );
}

#[test]
fn l2cap_frame_vectors_cover_every_frame_type_sar_and_outcome() {
    let corpus = load().expect("embedded corpus must validate");

    let sars: BTreeSet<L2capSar> = corpus
        .l2cap_frames
        .iter()
        .filter_map(|vector| match &vector.outcome {
            L2capFrameOutcome::Parsed(expected) => match expected.control {
                L2capFrameControl::I { sar, .. } => Some(sar),
                L2capFrameControl::S { .. } => None,
            },
            _ => None,
        })
        .collect();
    assert_eq!(sars.len(), 4, "missing an SAR value");

    let functions: BTreeSet<_> = corpus
        .l2cap_frames
        .iter()
        .filter_map(|vector| match &vector.outcome {
            L2capFrameOutcome::Parsed(expected) => match expected.control {
                L2capFrameControl::S { function, .. } => Some(function),
                L2capFrameControl::I { .. } => None,
            },
            _ => None,
        })
        .collect();
    assert_eq!(functions.len(), 4, "missing a supervisory function");

    assert!(
        corpus
            .l2cap_frames
            .iter()
            .any(|vector| matches!(&vector.outcome, L2capFrameOutcome::Parsed(_)))
    );
    assert!(
        corpus
            .l2cap_frames
            .iter()
            .any(|vector| matches!(&vector.outcome, L2capFrameOutcome::Malformed))
    );
    assert!(
        corpus
            .l2cap_frames
            .iter()
            .any(|vector| matches!(&vector.outcome, L2capFrameOutcome::BadFcs))
    );
    assert!(corpus.l2cap_frames.iter().any(|vector| !vector.fcs));
}

#[test]
fn profile_vectors_are_consistent() {
    let corpus = load().expect("embedded corpus must validate");

    let mut names = BTreeSet::new();
    for vector in &corpus.profile_uuids {
        assert!(
            names.insert(vector.name.as_str()),
            "duplicate {}",
            vector.name
        );
    }

    let mut ranges: Vec<(ProfileKind, u32, u32)> = Vec::new();
    for vector in &corpus.profile_sdp {
        let (start, end) = vector.handle_range;
        assert!(start <= end, "{}", vector.id);
        assert_eq!(start >> 16, end >> 16, "{}", vector.id);
        for (profile, other_start, other_end) in &ranges {
            if *profile == vector.profile {
                assert_eq!(
                    (*other_start, *other_end),
                    (start, end),
                    "{} uses a different range than another record of its profile",
                    vector.id
                );
                continue;
            }
            assert!(
                end < *other_start || start > *other_end,
                "{} overlaps another profile's range",
                vector.id
            );
        }
        ranges.push((vector.profile, start, end));

        if let Some(uuid) = vector.profile_uuid {
            assert!(
                vector.service_class_ids.contains(&uuid),
                "{} is missing its profile UUID",
                vector.id
            );
        }
        for uuid in &vector.eir_uuids16 {
            assert!(
                vector.service_class_ids.contains(uuid),
                "{} advertises {uuid:#06x} in EIR but not in SDP",
                vector.id
            );
        }
    }
}

#[test]
fn sdp_element_vectors_cover_every_type_and_outcome() {
    let corpus = load().expect("embedded corpus must validate");
    let types: BTreeSet<&str> = corpus
        .sdp_elements
        .iter()
        .filter_map(|vector| vector.value.as_ref().map(|value| value.type_name()))
        .collect();
    for expected in [
        "Nil",
        "Uint",
        "Int",
        "Uuid",
        "Text",
        "Bool",
        "Sequence",
        "Alternative",
        "Url",
    ] {
        assert!(types.contains(expected), "missing element type {expected}");
    }

    assert!(corpus.sdp_elements.iter().any(|vector| vector.check_encode));
    assert!(corpus.sdp_elements.iter().any(|vector| vector.malformed));
    assert!(
        corpus
            .sdp_elements
            .iter()
            .any(|vector| vector.limits.sequence_depth.is_some())
    );
    assert!(
        corpus
            .sdp_elements
            .iter()
            .any(|vector| vector.limits.elements.is_some())
    );
}

#[test]
fn sdp_pdu_vectors_cover_every_message() {
    let corpus = load().expect("embedded corpus must validate");
    let requests: BTreeSet<u8> = corpus
        .sdp_requests
        .iter()
        .map(|vector| vector.request.pdu_id())
        .collect();
    assert_eq!(requests, [0x02, 0x04, 0x06].into_iter().collect());

    let responses: BTreeSet<u8> = corpus
        .sdp_responses
        .iter()
        .map(|vector| vector.response.pdu_id())
        .collect();
    assert_eq!(responses, [0x01, 0x03, 0x05, 0x07].into_iter().collect());
}

#[test]
fn rfcomm_vectors_cover_every_frame_type_and_outcome() {
    let corpus = load().expect("embedded corpus must validate");
    let mut frame_types: HashSet<&str> = HashSet::new();
    let mut frame_outcomes: HashSet<&str> = HashSet::new();
    for vector in &corpus.rfcomm_frames {
        match &vector.outcome {
            RfcommFrameOutcome::Parsed(expect) => {
                frame_types.insert(expect.frame_type.as_str());
                frame_outcomes.insert("parsed");
            }
            RfcommFrameOutcome::Malformed => {
                frame_outcomes.insert("malformed");
            }
        }
    }
    assert_eq!(
        frame_types,
        ["sabm", "ua", "dm", "disc", "uih"].into_iter().collect(),
        "missing an RFCOMM frame type"
    );
    assert_eq!(
        frame_outcomes,
        ["parsed", "malformed"].into_iter().collect()
    );

    let mut mcc_kinds: HashSet<&str> = HashSet::new();
    let mut mcc_outcomes: HashSet<&str> = HashSet::new();
    for vector in &corpus.rfcomm_mcc {
        match &vector.outcome {
            RfcommMccOutcome::Parsed(expect) => {
                mcc_kinds.insert(expect.kind.as_str());
                mcc_outcomes.insert("parsed");
            }
            RfcommMccOutcome::Malformed => {
                mcc_outcomes.insert("malformed");
            }
        }
    }
    assert_eq!(
        mcc_kinds,
        ["pn", "rpn", "rls", "msc", "fcon", "fcoff", "test", "nsc"]
            .into_iter()
            .collect(),
        "missing an MCC command type"
    );
    assert_eq!(mcc_outcomes, ["parsed", "malformed"].into_iter().collect());
}

#[test]
fn avdtp_vectors_cover_every_signal_packet_and_outcome() {
    let corpus = load().expect("embedded corpus must validate");

    let mut signals: BTreeSet<u8> = corpus
        .avdtp_signal_encode
        .iter()
        .filter_map(|vector| vector.signal)
        .collect();
    signals.extend(
        corpus
            .avdtp_signal_data
            .iter()
            .map(|vector| vector.signal.as_raw()),
    );
    assert_eq!(signals, (0x01..=0x0d).collect(), "missing a signal id");

    let packet_types: HashSet<AvdtpPacketType> = corpus
        .avdtp_signal_encode
        .iter()
        .map(|vector| vector.packet_type)
        .collect();
    assert_eq!(packet_types.len(), 4, "missing a packet type");

    let message_types: HashSet<AvdtpMessageType> = corpus
        .avdtp_signal_encode
        .iter()
        .map(|vector| vector.message_type)
        .collect();
    assert_eq!(message_types.len(), 4, "missing a message type");

    assert!(
        corpus
            .avdtp_signal_decode
            .iter()
            .any(|vector| matches!(&vector.outcome, AvdtpDecodeOutcome::Parsed(_)))
    );
    assert!(
        corpus
            .avdtp_signal_decode
            .iter()
            .any(|vector| matches!(&vector.outcome, AvdtpDecodeOutcome::Malformed))
    );
    assert!(
        corpus
            .avdtp_capabilities
            .iter()
            .any(|vector| vector.capabilities.is_some())
    );
    assert!(
        corpus
            .avdtp_capabilities
            .iter()
            .any(|vector| vector.capabilities.is_none())
    );

    let media_types: HashSet<AvdtpMediaType> = corpus
        .avdtp_sep_info
        .iter()
        .map(|vector| vector.media_type)
        .collect();
    assert_eq!(media_types.len(), 3, "missing a media type");
    let sep_types: HashSet<AvdtpSepType> = corpus
        .avdtp_sep_info
        .iter()
        .map(|vector| vector.tsep)
        .collect();
    assert_eq!(sep_types.len(), 2, "missing a SEP type");
}
