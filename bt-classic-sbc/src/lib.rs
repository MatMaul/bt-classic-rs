//! `bt-classic-sbc` — a fixed-point, allocation-free SBC codec for A2DP and
//! HFP wideband speech.
//!
//! The crate is independent of the rest of the Bluetooth stack and can be used
//! standalone. It provides:
//!
//! - [`Config`] and typed block/subband/channel/frequency/allocation values;
//! - [`Capabilities`] parsing, encoding, intersection, and deterministic
//!   selection for AVDTP SBC Media Codec capabilities;
//! - a [`BitpoolPolicy`] that picks a bitpool from the negotiated range;
//! - [`Encoder`] and [`Decoder`] implementations of the A2DP mandatory SBC
//!   configurations (44.1/48 kHz, mono/dual/stereo/joint stereo, 4/8/12/16
//!   blocks, 4/8 subbands, SNR/loudness allocation, bitpool 2-53, CRC);
//! - mSBC (HFP wideband speech) support: the fixed 16 kHz mono codec
//!   configuration in [`Config::msbc`], plus the H2 packet framing, sequence
//!   tracking, and packet-loss concealment in [`msbc`].
//!
//! The codec uses fixed-point arithmetic, fixed-size state, no heap, and no
//! `unsafe` code. Encoder output is deterministic for a given input and
//! configuration.
//!
//! # Example
//!
//! ```
//! use bt_classic_sbc::{
//!     AllocationMethod, Blocks, ChannelMode, Config, Decoder, Encoder,
//!     SamplingFrequency, Subbands,
//! };
//!
//! let config = Config {
//!     frequency: SamplingFrequency::Hz44100,
//!     channel_mode: ChannelMode::JointStereo,
//!     blocks: Blocks::Sixteen,
//!     subbands: Subbands::Eight,
//!     allocation: AllocationMethod::Loudness,
//!     bitpool: 53,
//! };
//!
//! let pcm = [0i16; 256];
//! let mut encoder = Encoder::new(config).unwrap();
//! let mut frame = [0u8; 224];
//! let len = encoder.encode(&pcm, &mut frame).unwrap();
//!
//! let mut decoder = Decoder::new();
//! let mut decoded = [0i16; 256];
//! let info = decoder.decode(&frame[..len], &mut decoded).unwrap();
//! assert_eq!(info.samples, 256);
//! ```
//!
//! # See also
//!
//! `doc/profiles/A2DP.md` for the SBC/AVDTP integration and
//! `doc/profiles/HFP.md` for mSBC use in wideband speech.

#![no_std]
#![deny(unsafe_code)]
// The DSP loops index fixed-size tables directly to mirror the specification
// and keep the fixed-point arithmetic explicit.
#![allow(clippy::needless_range_loop)]

#[cfg(test)]
extern crate std;

/// Returns `N` when it is a compile-time dimension, or `runtime` for the
/// generic kernel instantiation (which passes zero).
#[inline(always)]
pub(crate) const fn dim<const N: usize>(runtime: usize) -> usize {
    if N == 0 { runtime } else { N }
}

pub mod capabilities;
pub mod config;
pub mod decoder;
pub mod encoder;
pub mod error;
pub mod msbc;

mod crc;
mod tables;

pub use capabilities::{CAPABILITY_LEN, Capabilities, choose_bitpool};
pub use config::{
    AllocationMethod, BitpoolPolicy, Blocks, ChannelMode, Config, MAX_BITPOOL, MAX_FRAME_LEN,
    MAX_PCM_SAMPLES, MIN_BITPOOL, MSBC_BITPOOL, MSBC_SYNC_WORD, Preferences, SBC_SYNC_WORD,
    SamplingFrequency, Subbands,
};
pub use decoder::{DecodedFrame, Decoder};
pub use encoder::{Encoder, SYNC_WORD};
pub use error::Error;
pub use msbc::{
    H2_HEADER_LEN, MSBC_FRAME_LEN, MSBC_PACKET_LEN, MSBC_PADDING_LEN, MSBC_PCM_SAMPLES,
    MsbcDecoder, MsbcEncoder, MsbcFrame, h2_header, h2_second_byte, h2_sequence,
};

/// Alias for [`Config`] using the name from the implementation plan.
pub type SbcConfig = Config;
/// Alias for [`Capabilities`] using the name from the implementation plan.
pub type SbcCapabilities = Capabilities;
/// Alias for [`Encoder`].
pub type SbcEncoder = Encoder;
/// Alias for [`Decoder`].
pub type SbcDecoder = Decoder;
