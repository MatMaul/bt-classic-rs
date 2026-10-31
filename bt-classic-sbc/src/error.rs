//! Errors produced by the SBC codec and capability negotiation.

/// An SBC codec or negotiation error.
#[derive(Clone, Copy, Debug, PartialEq, Eq, derive_more::Display, derive_more::Error)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Error {
    /// A parameter is outside its protocol-defined range.
    #[display("invalid parameter")]
    InvalidParameter,
    /// The configuration is not supported by the codec.
    #[display("unsupported SBC configuration")]
    UnsupportedConfiguration,
    /// The local and remote capabilities have no configuration in common.
    #[display("no common SBC configuration")]
    NoCommonConfiguration,
    /// The output buffer is too small.
    #[display("output buffer too small")]
    BufferTooSmall,
    /// The input is shorter than the announced frame or sample count.
    #[display("truncated SBC frame")]
    Truncated,
    /// The frame does not start with a supported SBC sync word.
    #[display("bad SBC sync word")]
    BadSyncWord,
    /// The frame header is structurally invalid.
    #[display("invalid SBC frame header")]
    InvalidHeader,
    /// The frame CRC does not match the header.
    #[display("SBC frame CRC mismatch")]
    BadCrc,
    /// The PCM buffer does not contain exactly one frame of samples.
    #[display("invalid PCM sample count")]
    InvalidSampleCount,
}
