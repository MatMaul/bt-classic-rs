//! Optional interoperability harness against FFmpeg's independent SBC codec.
//!
//! These tests are skipped when `ffmpeg` is not installed or does not provide
//! the SBC encoder. They write temporary files under the system temporary
//! directory and invoke FFmpeg with the raw `sbc` demuxer/muxer. The hermetic
//! golden-vector tests remain the default source of truth.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

use bt_classic_sbc::{
    AllocationMethod, Blocks, ChannelMode, Config, Decoder, Encoder, H2_HEADER_LEN, MSBC_FRAME_LEN,
    MSBC_PACKET_LEN, MSBC_PCM_SAMPLES, MsbcDecoder, MsbcEncoder, SamplingFrequency, Subbands,
};

static COUNTER: AtomicU32 = AtomicU32::new(0);

fn ffmpeg_path() -> Option<PathBuf> {
    let output = Command::new("ffmpeg").arg("-version").output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(PathBuf::from("ffmpeg"))
}

fn has_sbc_encoder(ffmpeg: &Path) -> bool {
    let Ok(output) = Command::new(ffmpeg)
        .arg("-hide_banner")
        .arg("-encoders")
        .output()
    else {
        return false;
    };
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .any(|line| line.contains(" sbc "))
}

fn temp_path(name: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("bt-classic-sbc-{}-{id}-{name}", std::process::id()))
}

fn run(command: &mut Command) -> Vec<u8> {
    let output = command
        .output()
        .unwrap_or_else(|error| panic!("failed to run {command:?}: {error}"));
    assert!(
        output.status.success(),
        "{command:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn write_pcm(path: &Path, samples: &[i16]) {
    let mut bytes = Vec::with_capacity(samples.len() * 2);
    for sample in samples {
        bytes.extend_from_slice(&sample.to_le_bytes());
    }
    std::fs::write(path, bytes).unwrap();
}

fn read_pcm(path: &Path) -> Vec<i16> {
    let bytes = std::fs::read(path).unwrap();
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|chunk| i16::from_le_bytes([chunk[0], chunk[1]]))
        .collect()
}

fn generate_pcm(channels: usize, frames: usize, samples_per_frame: usize) -> Vec<i16> {
    let rate = 44_100.0;
    let mut pcm = Vec::with_capacity(frames * samples_per_frame * channels);
    for frame in 0..frames * samples_per_frame {
        let time = frame as f64 / rate;
        let left = (core::f64::consts::TAU * 440.0 * time).sin() * 8_000.0
            + (core::f64::consts::TAU * 1_200.0 * time).sin() * 3_000.0;
        let right = (core::f64::consts::TAU * 660.0 * time).sin() * 6_000.0
            + (core::f64::consts::TAU * 300.0 * time).sin() * 2_000.0;
        for channel in 0..channels {
            pcm.push(if channel == 0 { left } else { right } as i16);
        }
    }
    pcm
}

/// Generates 16 kHz mono PCM content for mSBC interop tests.
fn generate_msbc_pcm(frames: usize) -> Vec<i16> {
    let rate = 16_000.0;
    let mut pcm = Vec::with_capacity(frames * MSBC_PCM_SAMPLES);
    for frame in 0..frames * MSBC_PCM_SAMPLES {
        let time = frame as f64 / rate;
        let value = (core::f64::consts::TAU * 440.0 * time).sin() * 8_000.0
            + (core::f64::consts::TAU * 1_200.0 * time).sin() * 3_000.0;
        pcm.push(value as i16);
    }
    pcm
}

fn assert_close(expected: &[i16], actual: &[i16], context: &str) {
    let length = expected.len().min(actual.len());
    assert!(length > 0, "{context}: no samples decoded");
    let max_difference = expected[..length]
        .iter()
        .zip(&actual[..length])
        .map(|(left, right)| (*left as i32 - *right as i32).unsigned_abs())
        .max()
        .unwrap_or(0);
    assert!(
        max_difference <= 1,
        "{context}: decoded PCM differs by up to {max_difference} (lengths {} vs {})",
        expected.len(),
        actual.len()
    );
}

#[test]
fn our_encoder_decodes_identically_in_ffmpeg() {
    let Some(ffmpeg) = ffmpeg_path() else {
        eprintln!("skipping FFmpeg interoperability test: ffmpeg is not installed");
        return;
    };

    let config = Config {
        frequency: SamplingFrequency::Hz44100,
        channel_mode: ChannelMode::JointStereo,
        blocks: Blocks::Sixteen,
        subbands: Subbands::Eight,
        allocation: AllocationMethod::Loudness,
        bitpool: 53,
    };
    let frames = 16;
    let input = generate_pcm(config.channels(), frames, config.pcm_frames());
    let mut encoder = Encoder::new(config).unwrap();
    let mut frame = [0u8; 224];
    let mut stream = Vec::new();
    let mut ours = Vec::new();
    let mut decoder = Decoder::new();
    for chunk in input.chunks(config.pcm_samples()) {
        let len = encoder.encode(chunk, &mut frame).unwrap();
        stream.extend_from_slice(&frame[..len]);
        let mut decoded = vec![0i16; config.pcm_samples()];
        decoder.decode(&frame[..len], &mut decoded).unwrap();
        ours.extend_from_slice(&decoded);
    }

    let sbc_path = temp_path("ours.sbc");
    let pcm_path = temp_path("ours.pcm");
    std::fs::write(&sbc_path, &stream).unwrap();
    run(Command::new(&ffmpeg)
        .args(["-hide_banner", "-loglevel", "error", "-f", "sbc", "-i"])
        .arg(&sbc_path)
        .args(["-f", "s16le", "-acodec", "pcm_s16le", "-y"])
        .arg(&pcm_path));
    let reference = read_pcm(&pcm_path);
    assert_close(&reference, &ours, "our encoder -> FFmpeg decoder");

    let _ = std::fs::remove_file(sbc_path);
    let _ = std::fs::remove_file(pcm_path);
}

#[test]
fn ffmpeg_encoder_is_decoded_identically() {
    let Some(ffmpeg) = ffmpeg_path() else {
        eprintln!("skipping FFmpeg interoperability test: ffmpeg is not installed");
        return;
    };
    if !has_sbc_encoder(&ffmpeg) {
        eprintln!("skipping FFmpeg interoperability test: the SBC encoder is unavailable");
        return;
    }

    let cases = [
        (SamplingFrequency::Hz44100, 2usize, "300k"),
        (SamplingFrequency::Hz48000, 2, "300k"),
        (SamplingFrequency::Hz32000, 1, "100k"),
        (SamplingFrequency::Hz16000, 1, "64k"),
    ];

    for (frequency, channels, bitrate) in cases {
        let rate = frequency.hertz().to_string();
        let channels_text = channels.to_string();
        // Use a frame count large enough for the smallest ffmpeg configuration.
        let input = generate_pcm(channels, 32, 64);
        let pcm_path = temp_path("ffmpeg-input.pcm");
        let sbc_path = temp_path("ffmpeg.sbc");
        let reference_path = temp_path("ffmpeg-reference.pcm");
        write_pcm(&pcm_path, &input);

        run(Command::new(&ffmpeg)
            .args(["-hide_banner", "-loglevel", "error", "-f", "s16le", "-ar"])
            .arg(&rate)
            .args(["-ac"])
            .arg(&channels_text)
            .args(["-i"])
            .arg(&pcm_path)
            .args(["-c:a", "sbc", "-b:a", bitrate, "-f", "sbc", "-y"])
            .arg(&sbc_path));
        run(Command::new(&ffmpeg)
            .args(["-hide_banner", "-loglevel", "error", "-f", "sbc", "-i"])
            .arg(&sbc_path)
            .args(["-f", "s16le", "-acodec", "pcm_s16le", "-y"])
            .arg(&reference_path));

        let stream = std::fs::read(&sbc_path).unwrap();
        let reference = read_pcm(&reference_path);
        let mut decoder = Decoder::new();
        let mut ours = Vec::new();
        let mut position = 0;
        while position + 4 <= stream.len() {
            let Ok(frame_len) = Decoder::frame_len(&stream[position..]) else {
                break;
            };
            if position + frame_len > stream.len() {
                break;
            }
            let config = Decoder::parse_config(&stream[position..]).unwrap();
            let mut decoded = vec![0i16; config.pcm_samples()];
            decoder
                .decode(&stream[position..position + frame_len], &mut decoded)
                .unwrap();
            ours.extend_from_slice(&decoded);
            position += frame_len;
        }

        assert_close(
            &reference,
            &ours,
            &format!("FFmpeg {rate} Hz / {channels} ch encoder -> our decoder"),
        );

        let _ = std::fs::remove_file(pcm_path);
        let _ = std::fs::remove_file(sbc_path);
        let _ = std::fs::remove_file(reference_path);
    }
}

/// Encodes 16 kHz mono PCM and returns the concatenated raw mSBC frames plus
/// our own decode of them.
fn encode_msbc(input: &[i16]) -> (Vec<u8>, Vec<i16>) {
    let mut encoder = MsbcEncoder::new();
    let mut decoder = MsbcDecoder::new();
    let mut frame = [0u8; MSBC_FRAME_LEN];
    let mut frame_pcm = vec![0i16; MSBC_PCM_SAMPLES];
    let mut stream = Vec::new();
    let mut ours = Vec::new();
    for chunk in input.chunks(MSBC_PCM_SAMPLES) {
        let len = encoder.encode_frame(chunk, &mut frame).unwrap();
        assert_eq!(len, MSBC_FRAME_LEN);
        assert_eq!(frame[0], 0xAD);
        assert_eq!(&frame[1..3], &[0x00, 0x00]);
        stream.extend_from_slice(&frame[..len]);
        decoder.decode_frame(&frame[..len], &mut frame_pcm).unwrap();
        ours.extend_from_slice(&frame_pcm);
    }
    (stream, ours)
}

/// Returns the best integer delay and SNR (dB) between two mono streams.
///
/// A negative delay means `output` leads `input`, which is the usual SBC
/// analysis/synthesis alignment.
fn best_lag_snr(input: &[i16], output: &[i16]) -> (isize, f64) {
    let mut best = (0isize, f64::NEG_INFINITY);
    for lag in -256isize..=256 {
        let start = 200usize;
        let end = input.len().saturating_sub(200);
        let mut signal = 0f64;
        let mut noise = 0f64;
        for (frame, expected) in input.iter().enumerate().take(end).skip(start) {
            let index = frame as isize + lag;
            if index < 0 || index as usize >= output.len() {
                continue;
            }
            let expected = *expected as f64;
            let actual = output[index as usize] as f64;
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
fn our_msbc_encoder_decodes_identically_in_ffmpeg() {
    let Some(ffmpeg) = ffmpeg_path() else {
        eprintln!("skipping FFmpeg interoperability test: ffmpeg is not installed");
        return;
    };

    let frames = 16;
    let input = generate_msbc_pcm(frames);
    let (stream, ours) = encode_msbc(&input);
    assert_eq!(stream.len(), frames * MSBC_FRAME_LEN);

    let sbc_path = temp_path("ours.msbc");
    let pcm_path = temp_path("ours-msbc.pcm");
    std::fs::write(&sbc_path, &stream).unwrap();
    run(Command::new(&ffmpeg)
        .args(["-hide_banner", "-loglevel", "error", "-f", "sbc", "-i"])
        .arg(&sbc_path)
        .args(["-f", "s16le", "-acodec", "pcm_s16le", "-y"])
        .arg(&pcm_path));
    let reference = read_pcm(&pcm_path);
    assert!(reference.len() >= ours.len());
    assert_close(&ours, &reference, "our mSBC encoder -> FFmpeg decoder");

    // Also check that the encoded stream actually reconstructs the input. A
    // decoder comparison alone cannot catch an encoder that produces the same
    // wrong audio in both implementations.
    let (lag, snr) = best_lag_snr(&input, &reference);
    assert!(
        snr > 20.0,
        "our mSBC encoder quality is too low: lag {lag}, {snr:.1} dB"
    );

    let _ = std::fs::remove_file(sbc_path);
    let _ = std::fs::remove_file(pcm_path);
}

#[test]
fn ffmpeg_msbc_encoder_is_decoded_identically() {
    let Some(ffmpeg) = ffmpeg_path() else {
        eprintln!("skipping FFmpeg interoperability test: ffmpeg is not installed");
        return;
    };
    if !has_sbc_encoder(&ffmpeg) {
        eprintln!("skipping FFmpeg interoperability test: the SBC encoder is unavailable");
        return;
    }

    let frames = 16;
    let input = generate_msbc_pcm(frames);
    let pcm_path = temp_path("ffmpeg-msbc-input.pcm");
    let sbc_path = temp_path("ffmpeg.msbc");
    let reference_path = temp_path("ffmpeg-msbc-reference.pcm");
    write_pcm(&pcm_path, &input);

    run(Command::new(&ffmpeg)
        .args([
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "s16le",
            "-ar",
            "16000",
        ])
        .args(["-ac", "1", "-i"])
        .arg(&pcm_path)
        .args(["-c:a", "sbc", "-profile:a", "msbc", "-f", "sbc", "-y"])
        .arg(&sbc_path));
    run(Command::new(&ffmpeg)
        .args(["-hide_banner", "-loglevel", "error", "-f", "sbc", "-i"])
        .arg(&sbc_path)
        .args(["-f", "s16le", "-acodec", "pcm_s16le", "-y"])
        .arg(&reference_path));

    let stream = std::fs::read(&sbc_path).unwrap();
    assert!(!stream.is_empty(), "FFmpeg produced no mSBC frames");
    assert_eq!(
        stream[0], 0xAD,
        "FFmpeg fell back to standard SBC instead of mSBC"
    );
    assert_eq!(stream.len() % MSBC_FRAME_LEN, 0);

    let reference = read_pcm(&reference_path);
    let mut decoder = Decoder::new();
    let mut ours = Vec::new();
    for chunk in stream.as_chunks::<MSBC_FRAME_LEN>().0 {
        let config = Decoder::parse_config(chunk).unwrap();
        assert_eq!(config, Config::msbc());
        let mut decoded = vec![0i16; config.pcm_samples()];
        decoder.decode(chunk, &mut decoded).unwrap();
        ours.extend_from_slice(&decoded);
    }
    assert!(reference.len() >= ours.len());
    assert_close(&ours, &reference, "FFmpeg mSBC encoder -> our decoder");

    let _ = std::fs::remove_file(pcm_path);
    let _ = std::fs::remove_file(sbc_path);
    let _ = std::fs::remove_file(reference_path);
}

#[test]
fn our_msbc_h2_packets_round_trip_through_raw_frames() {
    let frames = 8;
    let input = generate_msbc_pcm(frames);
    let mut encoder = MsbcEncoder::new();
    let mut decoder = MsbcDecoder::new();
    let mut packet = [0u8; MSBC_PACKET_LEN];
    let mut frame = [0u8; MSBC_FRAME_LEN];
    let mut raw_decoder = MsbcDecoder::new();
    let mut from_packet = vec![0i16; MSBC_PCM_SAMPLES];
    let mut from_frame = vec![0i16; MSBC_PCM_SAMPLES];
    for chunk in input.chunks(MSBC_PCM_SAMPLES) {
        let mut frame_encoder = encoder.clone();
        assert_eq!(
            encoder.encode_packet(chunk, &mut packet),
            Ok(MSBC_PACKET_LEN)
        );
        let len = frame_encoder.encode_frame(chunk, &mut frame).unwrap();
        assert_eq!(
            &packet[H2_HEADER_LEN..H2_HEADER_LEN + MSBC_FRAME_LEN],
            &frame[..len],
            "H2 framing must not alter the SBC frame"
        );
        decoder.decode_packet(&packet, &mut from_packet).unwrap();
        raw_decoder
            .decode_frame(&frame[..len], &mut from_frame)
            .unwrap();
        assert_eq!(from_packet, from_frame);
    }
}
