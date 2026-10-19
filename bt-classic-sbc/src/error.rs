//! Errors produced by the SBC codec and capability negotiation.

use core::fmt;

/// An SBC codec or negotiation error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Error {
    /// A parameter is outside its protocol-defined range.
    InvalidParameter,
    /// The configuration is not supported by the codec.
    UnsupportedConfiguration,
    /// The local and remote capabilities have no configuration in common.
    NoCommonConfiguration,
    /// The output buffer is too small.
    BufferTooSmall,
    /// The input is shorter than the announced frame or sample count.
    Truncated,
    /// The frame does not start with a supported SBC sync word.
    BadSyncWord,
    /// The frame header is structurally invalid.
    InvalidHeader,
    /// The frame CRC does not match the header.
    BadCrc,
    /// The PCM buffer does not contain exactly one frame of samples.
    InvalidSampleCount,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidParameter => f.write_str("invalid parameter"),
            Self::UnsupportedConfiguration => f.write_str("unsupported SBC configuration"),
            Self::NoCommonConfiguration => f.write_str("no common SBC configuration"),
            Self::BufferTooSmall => f.write_str("output buffer too small"),
            Self::Truncated => f.write_str("truncated SBC frame"),
            Self::BadSyncWord => f.write_str("bad SBC sync word"),
            Self::InvalidHeader => f.write_str("invalid SBC frame header"),
            Self::BadCrc => f.write_str("SBC frame CRC mismatch"),
            Self::InvalidSampleCount => f.write_str("invalid PCM sample count"),
        }
    }
}

impl core::error::Error for Error {}
