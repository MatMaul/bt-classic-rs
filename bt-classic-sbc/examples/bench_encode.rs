//! Ad-hoc encoder throughput benchmark.
//!
//! Run with `cargo run --release -p bt-classic-sbc --example bench_encode`.
//! Host timings are a proxy only: the definitive numbers come from the target
//! with the DWT cycle counter. Reports the best and median round to reduce
//! scheduler noise.

use std::hint::black_box;
use std::time::Instant;

use bt_classic_sbc::{
    AllocationMethod, Blocks, ChannelMode, Config, Encoder, MAX_FRAME_LEN, SamplingFrequency,
    Subbands,
};

fn pcm_for(config: Config, frames: usize, seed: &mut u32) -> Vec<i16> {
    let mut pcm = Vec::with_capacity(frames * config.pcm_samples());
    for _ in 0..frames {
        for _ in 0..config.pcm_samples() {
            *seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            pcm.push(((*seed >> 16) as i32 % 24_001 - 12_000) as i16);
        }
    }
    pcm
}

fn bench(name: &str, config: Config, frames: usize) {
    let mut encoder = Encoder::new(config).unwrap();
    let mut seed = 0x1234_5678u32;
    let pcm = pcm_for(config, frames, &mut seed);
    let mut out = [0u8; MAX_FRAME_LEN];
    let samples = config.pcm_samples();

    // Warm up the caches and the branch predictor.
    for _ in 0..3 {
        for frame in pcm.chunks_exact(samples) {
            encoder
                .encode(black_box(frame), black_box(&mut out))
                .unwrap();
        }
    }

    let rounds = 60;
    let mut ns_per_frame = Vec::with_capacity(rounds);
    for _ in 0..rounds {
        let start = Instant::now();
        for frame in pcm.chunks_exact(samples) {
            black_box(
                encoder
                    .encode(black_box(frame), black_box(&mut out))
                    .unwrap(),
            );
        }
        ns_per_frame.push(start.elapsed().as_nanos() as f64 / frames as f64);
    }

    ns_per_frame.sort_by(|a, b| a.total_cmp(b));
    let best = ns_per_frame[0];
    let median = ns_per_frame[rounds / 2];
    let margin = |ns: f64| ns * 1e-9 * config.frequency.hertz() as f64 / config.pcm_frames() as f64;
    println!(
        "{name:<28} best {best:>8.0} ns/frame ({:.0}x rt)  median {median:>8.0} ns/frame ({:.0}x rt)",
        1.0 / margin(best),
        1.0 / margin(median),
    );
}

fn main() {
    let a2dp = Config {
        frequency: SamplingFrequency::Hz44100,
        channel_mode: ChannelMode::JointStereo,
        blocks: Blocks::Sixteen,
        subbands: Subbands::Eight,
        allocation: AllocationMethod::Loudness,
        bitpool: 53,
    };
    bench("a2dp 44.1k joint stereo", a2dp, 512);
    bench(
        "a2dp 44.1k stereo",
        Config {
            channel_mode: ChannelMode::Stereo,
            ..a2dp
        },
        512,
    );
    bench(
        "a2dp 48k joint snr",
        Config {
            frequency: SamplingFrequency::Hz48000,
            allocation: AllocationMethod::Snr,
            ..a2dp
        },
        512,
    );
    bench(
        "a2dp 44.1k joint 4sb (generic)",
        Config {
            subbands: Subbands::Four,
            ..a2dp
        },
        512,
    );
    bench(
        "a2dp 44.1k mono (generic)",
        Config {
            channel_mode: ChannelMode::Mono,
            ..a2dp
        },
        512,
    );
    bench("msbc", Config::msbc(), 2048);
}
