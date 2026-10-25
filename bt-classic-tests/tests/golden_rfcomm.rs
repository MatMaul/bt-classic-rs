//! Golden RFCOMM frame and MCC vectors.
//!
//! The corpus in `bt-classic-test-vectors` is independent of the profile
//! crate. These tests decode each vector, compare every field, and re-encode
//! it to prove the codec is symmetric.

use bt_classic_rfcomm::frame::{self, FrameType};
use bt_classic_rfcomm::mcc::{self, Mcc, MccType};
use bt_classic_test_vectors::{
    RfcommFrameExpect, RfcommFrameOutcome, RfcommMccExpect, RfcommMccOutcome, load,
};

fn frame_type(name: &str) -> FrameType {
    match name {
        "sabm" => FrameType::Sabm,
        "ua" => FrameType::Ua,
        "dm" => FrameType::Dm,
        "disc" => FrameType::Disc,
        "uih" => FrameType::Uih,
        other => panic!("unknown frame type `{other}`"),
    }
}

fn mcc_type(name: &str) -> MccType {
    match name {
        "pn" => MccType::Pn,
        "rpn" => MccType::Rpn,
        "rls" => MccType::Rls,
        "msc" => MccType::Msc,
        "fcon" => MccType::Fcon,
        "fcoff" => MccType::Fcoff,
        "test" => MccType::Test,
        "nsc" => MccType::Nsc,
        other => panic!("unknown MCC type `{other}`"),
    }
}

fn check_frame(vector: &bt_classic_test_vectors::RfcommFrameVector, expect: &RfcommFrameExpect) {
    let (decoded, consumed) =
        frame::parse(&vector.packet).unwrap_or_else(|error| panic!("{}: {error:?}", vector.id));
    assert_eq!(consumed, vector.packet.len(), "{}", vector.id);
    assert_eq!(decoded.dlci, expect.dlci, "{}", vector.id);
    assert_eq!(decoded.command, expect.command, "{}", vector.id);
    assert_eq!(
        decoded.frame_type,
        frame_type(&expect.frame_type),
        "{}",
        vector.id
    );
    assert_eq!(decoded.pf, expect.pf, "{}", vector.id);
    assert_eq!(decoded.credit, expect.credit, "{}", vector.id);
    assert_eq!(decoded.info, expect.info.as_slice(), "{}", vector.id);

    let mut encoded = [0u8; 1024];
    let control = frame::control(frame_type(&expect.frame_type), expect.pf);
    let len = frame::encode(
        &mut encoded,
        expect.dlci,
        expect.command,
        control,
        expect.credit,
        &expect.info,
    )
    .unwrap_or_else(|error| panic!("{}: {error:?}", vector.id));
    assert_eq!(&encoded[..len], vector.packet.as_slice(), "{}", vector.id);
}

fn check_mcc(vector: &bt_classic_test_vectors::RfcommMccVector, expect: &RfcommMccExpect) {
    let decoded =
        Mcc::parse(&vector.info).unwrap_or_else(|error| panic!("{}: {error:?}", vector.id));
    assert_eq!(decoded.kind, mcc_type(&expect.kind), "{}", vector.id);
    assert_eq!(decoded.command, expect.command, "{}", vector.id);
    assert_eq!(decoded.value, expect.value.as_slice(), "{}", vector.id);

    let mut encoded = [0u8; 160];
    let len = mcc::encode_info(
        &mut encoded,
        mcc_type(&expect.kind),
        expect.command,
        &expect.value,
    )
    .unwrap_or_else(|error| panic!("{}: {error:?}", vector.id));
    assert_eq!(&encoded[..len], vector.info.as_slice(), "{}", vector.id);
}

#[test]
fn rfcomm_frame_vectors_match_the_codec() {
    let corpus = load().expect("corpus loads");
    assert!(!corpus.rfcomm_frames.is_empty());
    for vector in &corpus.rfcomm_frames {
        match &vector.outcome {
            RfcommFrameOutcome::Parsed(expect) => check_frame(vector, expect),
            RfcommFrameOutcome::Malformed => {
                assert!(frame::parse(&vector.packet).is_err(), "{}", vector.id);
            }
        }
    }
}

#[test]
fn rfcomm_mcc_vectors_match_the_codec() {
    let corpus = load().expect("corpus loads");
    assert!(!corpus.rfcomm_mcc.is_empty());
    for vector in &corpus.rfcomm_mcc {
        match &vector.outcome {
            RfcommMccOutcome::Parsed(expect) => check_mcc(vector, expect),
            RfcommMccOutcome::Malformed => {
                assert!(Mcc::parse(&vector.info).is_err(), "{}", vector.id);
            }
        }
    }
}

#[test]
fn rfcomm_fcs_is_ones_complement_crc8() {
    // Empty input folds to the initial value, so the FCS is its complement.
    assert_eq!(frame::fcs(&[]), 0x00);
    assert_eq!(frame::fcs(&[0x03, 0x3f]), 0xfc);
    assert_eq!(frame::fcs(&[0x0b, 0xef]), 0x9a);
}
