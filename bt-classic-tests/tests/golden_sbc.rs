//! Golden SBC codec vectors.
//!
//! The corpus is produced by an independent FFmpeg encoder/decoder. The
//! assertions below drive the public `bt-classic-sbc` API.

use bt_classic_sbc::{
    AllocationMethod, Blocks, Capabilities, ChannelMode, Config, Decoder, Error, SamplingFrequency,
    Subbands,
};
use bt_classic_test_vectors::{
    SbcAllocation, SbcCapabilitiesOutcome, SbcChannelMode, SbcConfigExpect, SbcFrameOutcome,
    SbcFrequency,
};

fn frequency(value: SbcFrequency) -> SamplingFrequency {
    match value {
        SbcFrequency::Hz16000 => SamplingFrequency::Hz16000,
        SbcFrequency::Hz32000 => SamplingFrequency::Hz32000,
        SbcFrequency::Hz44100 => SamplingFrequency::Hz44100,
        SbcFrequency::Hz48000 => SamplingFrequency::Hz48000,
    }
}

fn channel_mode(value: SbcChannelMode) -> ChannelMode {
    match value {
        SbcChannelMode::Mono => ChannelMode::Mono,
        SbcChannelMode::DualChannel => ChannelMode::DualChannel,
        SbcChannelMode::Stereo => ChannelMode::Stereo,
        SbcChannelMode::JointStereo => ChannelMode::JointStereo,
    }
}

fn allocation(value: SbcAllocation) -> AllocationMethod {
    match value {
        SbcAllocation::Snr => AllocationMethod::Snr,
        SbcAllocation::Loudness => AllocationMethod::Loudness,
    }
}

fn blocks(value: u8) -> Blocks {
    match value {
        4 => Blocks::Four,
        8 => Blocks::Eight,
        12 => Blocks::Twelve,
        16 => Blocks::Sixteen,
        other => panic!("unsupported block length {other}"),
    }
}

fn subbands(value: u8) -> Subbands {
    match value {
        4 => Subbands::Four,
        8 => Subbands::Eight,
        other => panic!("unsupported subband count {other}"),
    }
}

fn config(value: &SbcConfigExpect) -> Config {
    Config {
        frequency: frequency(value.frequency),
        channel_mode: channel_mode(value.channel_mode),
        blocks: blocks(value.blocks),
        subbands: subbands(value.subbands),
        allocation: allocation(value.allocation),
        bitpool: value.bitpool,
    }
}

#[test]
fn capability_vectors() {
    let corpus = bt_classic_test_vectors::load().expect("corpus loads");
    assert!(!corpus.sbc_capabilities.is_empty());
    for vector in &corpus.sbc_capabilities {
        match &vector.outcome {
            SbcCapabilitiesOutcome::Parsed(expect) => {
                let capabilities = Capabilities::decode(&vector.bytes)
                    .unwrap_or_else(|error| panic!("{}: {error:?}", vector.id));
                assert_eq!(
                    capabilities.sampling_frequencies, expect.sampling_frequencies,
                    "{}",
                    vector.id
                );
                assert_eq!(
                    capabilities.channel_modes, expect.channel_modes,
                    "{}",
                    vector.id
                );
                assert_eq!(capabilities.blocks, expect.blocks, "{}", vector.id);
                assert_eq!(capabilities.subbands, expect.subbands, "{}", vector.id);
                assert_eq!(
                    capabilities.allocation_methods, expect.allocation_methods,
                    "{}",
                    vector.id
                );
                assert_eq!(
                    capabilities.min_bitpool, expect.min_bitpool,
                    "{}",
                    vector.id
                );
                assert_eq!(
                    capabilities.max_bitpool, expect.max_bitpool,
                    "{}",
                    vector.id
                );

                let mut encoded = [0u8; 6];
                let len = capabilities
                    .encode(&mut encoded)
                    .unwrap_or_else(|error| panic!("{}: {error:?}", vector.id));
                assert_eq!(&encoded[..len], &vector.bytes[..], "{}", vector.id);
            }
            SbcCapabilitiesOutcome::Malformed => {
                assert!(
                    Capabilities::decode(&vector.bytes).is_err(),
                    "{} should be malformed",
                    vector.id
                );
            }
        }
    }
}

#[test]
fn config_vectors() {
    let corpus = bt_classic_test_vectors::load().expect("corpus loads");
    assert!(!corpus.sbc_configs.is_empty());
    for vector in &corpus.sbc_configs {
        let config = config(&vector.config);
        if vector.valid {
            assert_eq!(config.validate(), Ok(()), "{}", vector.id);
            assert_eq!(
                config.frame_len(),
                vector.frame_len.expect("valid vector has a frame length"),
                "{}",
                vector.id
            );
        } else {
            assert!(
                config.validate().is_err(),
                "{} should be invalid",
                vector.id
            );
        }
    }
}

#[test]
fn frame_vectors() {
    let corpus = bt_classic_test_vectors::load().expect("corpus loads");
    assert!(!corpus.sbc_frames.is_empty());
    for vector in &corpus.sbc_frames {
        let mut decoder = Decoder::new();
        match &vector.outcome {
            SbcFrameOutcome::Parsed(expect) => {
                let expected_config = config(&expect.config);
                let mut position = 0;
                let mut pcm = Vec::new();
                loop {
                    let frame_len = Decoder::frame_len(&vector.bytes[position..])
                        .unwrap_or_else(|error| panic!("{}: {error:?}", vector.id));
                    let mut frame_pcm = vec![0i16; expected_config.pcm_samples()];
                    let info = decoder
                        .decode(
                            &vector.bytes[position..position + frame_len],
                            &mut frame_pcm,
                        )
                        .unwrap_or_else(|error| panic!("{}: {error:?}", vector.id));
                    assert_eq!(info.config, expected_config, "{}", vector.id);
                    assert_eq!(info.bytes_consumed, frame_len, "{}", vector.id);
                    pcm.extend_from_slice(&frame_pcm);
                    position += frame_len;
                    if position == vector.bytes.len() {
                        break;
                    }
                }
                assert_eq!(pcm, expect.pcm, "{} PCM mismatch", vector.id);
            }
            SbcFrameOutcome::BadCrc => {
                let mut pcm = [0i16; 256];
                let error = decoder
                    .decode(&vector.bytes, &mut pcm)
                    .expect_err("bad CRC must be rejected");
                assert_eq!(error, Error::BadCrc, "{}", vector.id);
            }
            SbcFrameOutcome::Malformed => {
                let mut pcm = [0i16; 256];
                assert!(
                    decoder.decode(&vector.bytes, &mut pcm).is_err(),
                    "{} should be malformed",
                    vector.id
                );
            }
        }
    }
}
