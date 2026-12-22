//! SBC codec integration tests.
//!
//! These tests cover every mandatory A2DP configuration, bitpool extremes,
//! hostile input, CRC handling, and an approximate round-trip SNR. They do not
//! invoke external tools; the FFmpeg interoperability harness is separate.

use bt_classic_sbc::{
    AllocationMethod, BitpoolPolicy, Blocks, Capabilities, ChannelMode, Config, Decoder, Encoder,
    Error, MAX_FRAME_LEN, MSBC_PACKET_LEN, MSBC_PCM_SAMPLES, MSBC_SYNC_WORD, MsbcDecoder,
    MsbcEncoder, Preferences, SamplingFrequency, Subbands,
};

const FREQUENCIES: [SamplingFrequency; 4] = [
    SamplingFrequency::Hz16000,
    SamplingFrequency::Hz32000,
    SamplingFrequency::Hz44100,
    SamplingFrequency::Hz48000,
];
const MODES: [ChannelMode; 4] = [
    ChannelMode::Mono,
    ChannelMode::DualChannel,
    ChannelMode::Stereo,
    ChannelMode::JointStereo,
];
const BLOCKS: [Blocks; 4] = [Blocks::Four, Blocks::Eight, Blocks::Twelve, Blocks::Sixteen];
const SUBBANDS: [Subbands; 2] = [Subbands::Four, Subbands::Eight];
const ALLOCATIONS: [AllocationMethod; 2] = [AllocationMethod::Snr, AllocationMethod::Loudness];

fn config(
    frequency: SamplingFrequency,
    channel_mode: ChannelMode,
    blocks: Blocks,
    subbands: Subbands,
    allocation: AllocationMethod,
    bitpool: u8,
) -> Config {
    Config {
        frequency,
        channel_mode,
        blocks,
        subbands,
        allocation,
        bitpool,
    }
}

fn noise_pcm(config: Config, frames: usize, seed: &mut u32, amplitude: i32) -> Vec<i16> {
    let mut pcm = Vec::with_capacity(frames * config.pcm_samples());
    for _ in 0..frames {
        for _ in 0..config.pcm_frames() {
            for _ in 0..config.channels() {
                *seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                let value = ((*seed >> 16) as i32 % (2 * amplitude + 1)) - amplitude;
                pcm.push(value as i16);
            }
        }
    }
    pcm
}

/// Encodes `frames` frames and decodes them, returning the decoded PCM.
fn round_trip(config: Config, frames: usize, seed: &mut u32) -> Vec<i16> {
    let mut encoder = Encoder::new(config).unwrap();
    let mut decoder = Decoder::new();
    let mut frame = [0u8; MAX_FRAME_LEN];
    let mut output = Vec::new();
    for _ in 0..frames {
        let pcm = noise_pcm(config, 1, seed, 12_000);
        let len = encoder.encode(&pcm, &mut frame).unwrap();
        assert_eq!(len, config.frame_len());
        let mut decoded = vec![0i16; config.pcm_samples()];
        let info = decoder.decode(&frame[..len], &mut decoded).unwrap();
        assert_eq!(info.config, config);
        assert_eq!(info.samples, config.pcm_samples());
        output.extend_from_slice(&decoded);
    }
    output
}

fn tone_pcm(config: Config, frames: usize) -> Vec<i16> {
    let rate = config.frequency.hertz() as f64;
    let pcm_frames = frames * config.pcm_frames();
    let mut pcm = Vec::with_capacity(pcm_frames * config.channels());
    for index in 0..pcm_frames {
        let time = index as f64 / rate;
        let left = (core::f64::consts::TAU * 1_000.0 * time).sin() * 12_000.0;
        let right = (core::f64::consts::TAU * 1_500.0 * time).sin() * 9_000.0;
        for channel in 0..config.channels() {
            pcm.push(if channel == 0 { left } else { right } as i16);
        }
    }
    pcm
}

fn best_lag_snr(input: &[i16], output: &[i16], channels: usize) -> (usize, f64) {
    let input_frames = input.len() / channels;
    let output_frames = output.len() / channels;
    let mut best = (0, f64::NEG_INFINITY);
    for lag in 0..=1000 {
        if lag + 200 >= input_frames || lag + 200 >= output_frames {
            break;
        }
        let mut signal = 0f64;
        let mut noise = 0f64;
        for frame in (lag + 100)..(input_frames.min(output_frames + lag) - 100) {
            let expected = input[frame * channels] as f64;
            let actual = output[(frame - lag) * channels] as f64;
            signal += expected * expected;
            noise += (expected - actual) * (expected - actual);
        }
        if signal > 0.0 {
            let snr = 10.0 * (signal / noise.max(1.0)).log10();
            if snr > best.1 {
                best = (lag, snr);
            }
        }
    }
    best
}

#[test]
fn every_mandatory_configuration_encodes_and_decodes() {
    let mut seed = 0x1234_5678u32;
    for frequency in FREQUENCIES {
        for channel_mode in MODES {
            for blocks in BLOCKS {
                for subbands in SUBBANDS {
                    for allocation in ALLOCATIONS {
                        let config =
                            config(frequency, channel_mode, blocks, subbands, allocation, 32);
                        let output = round_trip(config, 2, &mut seed);
                        assert!(
                            output.iter().any(|sample| *sample != 0),
                            "silent round-trip for {config:?}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn representative_configurations_have_reasonable_snr() {
    let configs = [
        config(
            SamplingFrequency::Hz44100,
            ChannelMode::JointStereo,
            Blocks::Sixteen,
            Subbands::Eight,
            AllocationMethod::Loudness,
            53,
        ),
        config(
            SamplingFrequency::Hz48000,
            ChannelMode::Stereo,
            Blocks::Sixteen,
            Subbands::Eight,
            AllocationMethod::Snr,
            48,
        ),
        config(
            SamplingFrequency::Hz44100,
            ChannelMode::Mono,
            Blocks::Sixteen,
            Subbands::Four,
            AllocationMethod::Loudness,
            32,
        ),
        config(
            SamplingFrequency::Hz44100,
            ChannelMode::DualChannel,
            Blocks::Eight,
            Subbands::Four,
            AllocationMethod::Snr,
            32,
        ),
        config(
            SamplingFrequency::Hz32000,
            ChannelMode::Stereo,
            Blocks::Twelve,
            Subbands::Eight,
            AllocationMethod::Loudness,
            40,
        ),
        config(
            SamplingFrequency::Hz16000,
            ChannelMode::JointStereo,
            Blocks::Four,
            Subbands::Four,
            AllocationMethod::Snr,
            24,
        ),
    ];

    for config in configs {
        let mut encoder = Encoder::new(config).unwrap();
        let mut decoder = Decoder::new();
        let frames = 64;
        let input = tone_pcm(config, frames);
        let mut frame = [0u8; MAX_FRAME_LEN];
        let mut output = Vec::new();
        for chunk in input.chunks(config.pcm_samples()) {
            let len = encoder.encode(chunk, &mut frame).unwrap();
            let mut decoded = vec![0i16; config.pcm_samples()];
            decoder.decode(&frame[..len], &mut decoded).unwrap();
            output.extend_from_slice(&decoded);
        }
        let (lag, snr) = best_lag_snr(&input, &output, config.channels());
        assert!(
            snr > 20.0,
            "round-trip SNR too low for {config:?}: lag {lag}, {snr}"
        );
    }
}

#[test]
fn bitpool_extremes_are_supported() {
    for bitpool in [2u8, 53] {
        for (mode, blocks, subbands) in [
            (ChannelMode::Mono, Blocks::Four, Subbands::Four),
            (ChannelMode::JointStereo, Blocks::Sixteen, Subbands::Eight),
            (ChannelMode::DualChannel, Blocks::Eight, Subbands::Four),
        ] {
            let config = config(
                SamplingFrequency::Hz44100,
                mode,
                blocks,
                subbands,
                AllocationMethod::Loudness,
                bitpool,
            );
            let mut seed = 0xDEAD_BEEFu32;
            let _ = round_trip(config, 2, &mut seed);
        }
    }
}

#[test]
fn high_bitpool_configurations_round_trip() {
    for (mode, blocks, subbands, bitpool) in [
        (ChannelMode::Mono, Blocks::Four, Subbands::Four, 64),
        (
            ChannelMode::JointStereo,
            Blocks::Sixteen,
            Subbands::Eight,
            250,
        ),
        (
            ChannelMode::DualChannel,
            Blocks::Sixteen,
            Subbands::Eight,
            128,
        ),
    ] {
        let config = config(
            SamplingFrequency::Hz44100,
            mode,
            blocks,
            subbands,
            AllocationMethod::Loudness,
            bitpool,
        );
        assert!(config.frame_len() <= MAX_FRAME_LEN);
        let mut seed = 0x1234_5678u32;
        let _ = round_trip(config, 2, &mut seed);
    }
}

#[test]
fn rejects_out_of_range_configurations() {
    // Mono with four subbands allows 2..=16 * 4 = 64 (B.5.1).
    for bitpool in [0u8, 1, 65, 255] {
        let config = config(
            SamplingFrequency::Hz44100,
            ChannelMode::Mono,
            Blocks::Four,
            Subbands::Four,
            AllocationMethod::Loudness,
            bitpool,
        );
        assert_eq!(config.validate(), Err(Error::InvalidParameter));
        assert_eq!(Encoder::new(config).err(), Some(Error::InvalidParameter));
    }
}

#[test]
fn crc_mismatch_is_rejected() {
    let config = config(
        SamplingFrequency::Hz44100,
        ChannelMode::JointStereo,
        Blocks::Sixteen,
        Subbands::Eight,
        AllocationMethod::Loudness,
        53,
    );
    let mut seed = 0xCAFE_F00Du32;
    let pcm = noise_pcm(config, 1, &mut seed, 12_000);
    let mut encoder = Encoder::new(config).unwrap();
    let mut frame = [0u8; MAX_FRAME_LEN];
    let len = encoder.encode(&pcm, &mut frame).unwrap();

    for index in [3usize, 4, 5, 9, 12] {
        let mut corrupted = frame;
        corrupted[index] ^= 0x01;
        let mut decoder = Decoder::new();
        let mut output = [0i16; 256];
        let result = decoder.decode(&corrupted[..len], &mut output);
        assert!(
            matches!(result, Err(Error::BadCrc) | Err(Error::InvalidParameter)),
            "corrupting byte {index} produced {result:?}"
        );
    }
}

#[test]
fn malformed_frames_are_rejected() {
    let mut decoder = Decoder::new();
    let mut output = [0i16; 256];
    assert_eq!(
        decoder.decode(&[0x00, 0xBD, 53, 0], &mut output),
        Err(Error::BadSyncWord)
    );
    assert_eq!(decoder.decode(&[0x9C], &mut output), Err(Error::Truncated));
    assert_eq!(
        decoder.decode(&[0x9C, 0xBD, 0, 0], &mut output),
        Err(Error::InvalidParameter)
    );
    assert_eq!(
        decoder.decode(&[0x9C, 0xBD, 53, 0], &mut output),
        Err(Error::Truncated)
    );
    assert_eq!(Decoder::parse_config(&[]), Err(Error::Truncated));
}

#[test]
fn hostile_input_never_panics() {
    let mut decoder = Decoder::new();
    let mut output = [0i16; 256];
    let mut seed = 0x0BAD_F00Du32;
    for length in 0..512usize {
        let mut bytes = vec![0u8; length];
        for byte in &mut bytes {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *byte = (seed >> 24) as u8;
        }
        let _ = decoder.decode(&bytes, &mut output);
    }

    // Mutate one byte of a valid frame at every position.
    let config = config(
        SamplingFrequency::Hz48000,
        ChannelMode::Stereo,
        Blocks::Eight,
        Subbands::Four,
        AllocationMethod::Loudness,
        24,
    );
    let mut seed = 0x1234_ABCDu32;
    let pcm = noise_pcm(config, 1, &mut seed, 12_000);
    let mut encoder = Encoder::new(config).unwrap();
    let mut frame = [0u8; MAX_FRAME_LEN];
    let len = encoder.encode(&pcm, &mut frame).unwrap();
    for index in 0..len {
        let mut corrupted = frame;
        corrupted[index] ^= 0xFF;
        let _ = decoder.decode(&corrupted[..len], &mut output);
    }
}

#[test]
fn extreme_pcm_is_bounded() {
    for (mode, blocks, subbands) in [
        (ChannelMode::Mono, Blocks::Sixteen, Subbands::Four),
        (ChannelMode::DualChannel, Blocks::Sixteen, Subbands::Eight),
        (ChannelMode::JointStereo, Blocks::Sixteen, Subbands::Eight),
    ] {
        let config = config(
            SamplingFrequency::Hz48000,
            mode,
            blocks,
            subbands,
            AllocationMethod::Loudness,
            53,
        );
        let mut encoder = Encoder::new(config).unwrap();
        let mut decoder = Decoder::new();
        let mut pcm = vec![0i16; config.pcm_samples()];
        for (index, sample) in pcm.iter_mut().enumerate() {
            *sample = if index % 2 == 0 { i16::MIN } else { i16::MAX };
        }
        let mut frame = [0u8; MAX_FRAME_LEN];
        let len = encoder.encode(&pcm, &mut frame).unwrap();
        let mut decoded = vec![0i16; config.pcm_samples()];
        decoder.decode(&frame[..len], &mut decoded).unwrap();
    }
}

#[test]
fn capabilities_negotiate_and_select() {
    let local = Capabilities::a2dp_mandatory();
    let remote = Capabilities::decode(&[0x00, 0x00, 0x3F, 0xFF, 0x02, 0x35]).unwrap();
    let common = local.intersect(&remote).unwrap();
    let selected = common.select(&Preferences::default()).unwrap();
    assert_eq!(selected.frequency, SamplingFrequency::Hz44100);
    assert_eq!(selected.channel_mode, ChannelMode::JointStereo);
    assert_eq!(selected.blocks, Blocks::Sixteen);
    assert_eq!(selected.subbands, Subbands::Eight);
    assert_eq!(selected.bitpool, 53);

    let fixed = Capabilities::from_config(selected);
    assert_eq!(fixed.select(&Preferences::default()), Ok(selected));

    assert_eq!(
        BitpoolPolicy::Fixed(54).choose(selected, 2, 53),
        Err(Error::InvalidParameter)
    );
}

#[test]
fn msbc_configuration_is_fixed_and_rejects_other_fifteen_block_configs() {
    let config = Config::msbc();
    assert_eq!(config.validate(), Ok(()));
    assert_eq!(config.frequency, SamplingFrequency::Hz16000);
    assert_eq!(config.channel_mode, ChannelMode::Mono);
    assert_eq!(config.blocks, Blocks::Fifteen);
    assert_eq!(config.subbands, Subbands::Eight);
    assert_eq!(config.allocation, AllocationMethod::Loudness);
    assert_eq!(config.bitpool, 26);
    assert_eq!(config.frame_len(), 57);
    assert_eq!(config.pcm_samples(), MSBC_PCM_SAMPLES);
    assert!(config.is_msbc());
    assert_eq!(config.sync_word(), MSBC_SYNC_WORD);

    // Blocks::Fifteen has no standard header encoding or capability bit, and
    // is deliberately absent from Blocks::ALL.
    assert_eq!(Blocks::Fifteen.raw(), 0);
    assert_eq!(Blocks::Fifteen.mask(), 0);
    assert!(!Blocks::ALL.contains(&Blocks::Fifteen));

    // Every other 15-block combination is rejected rather than silently
    // producing a frame the receiver cannot interpret.
    let mut variants = [Config::msbc(); 5];
    variants[0].bitpool = 27;
    variants[1].subbands = Subbands::Four;
    variants[2].allocation = AllocationMethod::Snr;
    variants[3].frequency = SamplingFrequency::Hz32000;
    variants[4].channel_mode = ChannelMode::JointStereo;
    for variant in variants {
        assert_eq!(variant.validate(), Err(Error::UnsupportedConfiguration));
        assert_eq!(
            Encoder::new(variant).err(),
            Some(Error::UnsupportedConfiguration)
        );
    }
}

#[test]
fn msbc_round_trip_has_reasonable_snr() {
    let config = Config::msbc();
    let frames = 64;
    let input = tone_pcm(config, frames);
    let mut encoder = MsbcEncoder::new();
    let mut decoder = MsbcDecoder::new();
    let mut packet = [0u8; MSBC_PACKET_LEN];
    let mut output = Vec::new();
    for chunk in input.chunks(MSBC_PCM_SAMPLES) {
        let len = encoder.encode_packet(chunk, &mut packet).unwrap();
        assert_eq!(len, MSBC_PACKET_LEN);
        assert_eq!(packet[0], 0x01);
        assert_eq!(packet[MSBC_PACKET_LEN - 1], 0);
        let mut decoded = vec![0i16; MSBC_PCM_SAMPLES];
        let frame = decoder.decode_packet(&packet[..len], &mut decoded).unwrap();
        assert!(!frame.concealed);
        assert_eq!(frame.lost, 0);
        output.extend_from_slice(&decoded);
    }
    let (lag, snr) = best_lag_snr(&input, &output, 1);
    assert!(snr > 20.0, "mSBC round-trip SNR too low: lag {lag}, {snr}");
}

#[test]
fn msbc_h2_sequence_wraps_and_reports_gaps() {
    let mut encoder = MsbcEncoder::new();
    let mut decoder = MsbcDecoder::new();
    let pcm = vec![1_234i16; MSBC_PCM_SAMPLES];
    let mut packets = vec![[0u8; MSBC_PACKET_LEN]; 6];
    for (index, packet) in packets.iter_mut().enumerate() {
        encoder.encode_packet(&pcm, packet).unwrap();
        assert_eq!(packet[1], [0x08u8, 0x38, 0xC8, 0xF8][index % 4]);
    }
    assert_eq!(encoder.sequence(), 6 % 4);

    let mut decoded = vec![0i16; MSBC_PCM_SAMPLES];
    let first = decoder.decode_packet(&packets[0], &mut decoded).unwrap();
    assert_eq!(first.sequence, Some(0));
    assert_eq!(first.lost, 0);

    // Skip sequence 1: the receiver learns one packet is missing.
    let third = decoder.decode_packet(&packets[2], &mut decoded).unwrap();
    assert_eq!(third.sequence, Some(2));
    assert_eq!(third.lost, 1);

    let fourth = decoder.decode_packet(&packets[3], &mut decoded).unwrap();
    assert_eq!(fourth.lost, 0);

    // Sequence wraps from 3 to 0 without reporting a gap.
    let fifth = decoder.decode_packet(&packets[4], &mut decoded).unwrap();
    assert_eq!(fifth.sequence, Some(0));
    assert_eq!(fifth.lost, 0);

    // A skipped wrap-back to the same sequence number wraps to 3.
    let mut decoder = MsbcDecoder::new();
    decoder.decode_packet(&packets[0], &mut decoded).unwrap();
    let repeated = decoder.decode_packet(&packets[0], &mut decoded).unwrap();
    assert_eq!(repeated.lost, 3);
}

#[test]
fn msbc_corrupt_packets_are_concealed_and_bounded() {
    let config = Config::msbc();
    let mut seed = 0x5EED_F00Du32;
    let pcm = noise_pcm(config, 1, &mut seed, 12_000);
    let mut encoder = MsbcEncoder::new();
    let mut packet = [0u8; MSBC_PACKET_LEN];
    encoder.encode_packet(&pcm, &mut packet).unwrap();

    let mut decoder = MsbcDecoder::new();
    let mut decoded = vec![0i16; MSBC_PCM_SAMPLES];
    decoder.decode_packet(&packet, &mut decoded).unwrap();

    // A corrupted SBC payload fails the CRC and yields concealment output
    // rather than an error, so the caller keeps a contiguous PCM stream.
    let mut corrupt = packet;
    corrupt[8] ^= 0xFF;
    let frame = decoder.decode_packet(&corrupt, &mut decoded).unwrap();
    assert!(frame.concealed);
    assert_eq!(frame.samples, MSBC_PCM_SAMPLES);
    assert!(decoded.iter().any(|sample| *sample != 0));

    // Successive concealment decays to silence and never exceeds the sample
    // range.
    let mut previous = u32::MAX;
    for _ in 0..20 {
        let mut concealed = vec![0i16; MSBC_PCM_SAMPLES];
        decoder.conceal(&mut concealed).unwrap();
        let peak = concealed
            .iter()
            .map(|sample| (*sample as i32).unsigned_abs())
            .max()
            .unwrap();
        assert!(peak <= previous);
        previous = peak;
    }
    assert_eq!(previous, 0);
}

#[test]
fn msbc_hostile_packets_never_panic() {
    let mut decoder = MsbcDecoder::new();
    let mut output = [0i16; MSBC_PCM_SAMPLES];
    let mut seed = 0x0BAD_5EEDu32;
    for length in 0..=MSBC_PACKET_LEN {
        for _ in 0..16 {
            let mut bytes = vec![0u8; length];
            for byte in &mut bytes {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                *byte = (seed >> 24) as u8;
            }
            let _ = decoder.decode_packet(&bytes, &mut output);
        }
    }

    // Mutate every octet of a valid packet, including the H2 header.
    let mut encoder = MsbcEncoder::new();
    let pcm = vec![1_000i16; MSBC_PCM_SAMPLES];
    let mut packet = [0u8; MSBC_PACKET_LEN];
    encoder.encode_packet(&pcm, &mut packet).unwrap();
    for index in 0..MSBC_PACKET_LEN {
        let mut corrupted = packet;
        corrupted[index] ^= 0xFF;
        let _ = decoder.decode_packet(&corrupted, &mut output);
    }

    let mut tiny = [0i16; 1];
    assert_eq!(
        decoder.decode_packet(&packet, &mut tiny),
        Err(Error::BufferTooSmall)
    );
}
