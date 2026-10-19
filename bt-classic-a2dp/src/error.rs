//! Errors produced by the A2DP profile.

use core::fmt;

use crate::avdtp::signal::ProtocolError;

/// An error produced by an A2DP/AVDTP operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Error {
    /// The core rejected the request or reported a protocol error.
    Core(bt_classic_core::Error),
    /// An AVDTP packet was malformed.
    Malformed(ProtocolError),
    /// A parameter is outside its protocol-defined range.
    InvalidParameter,
    /// A bounded queue, table, or buffer is full.
    NoResources,
    /// The operation cannot proceed until queued output is delivered.
    WouldBlock,
    /// The requested endpoint, channel, or operation does not exist.
    NotFound,
    /// The operation is not valid in the current session state.
    UnexpectedState,
    /// The requested feature is not implemented.
    Unsupported,
    /// The link does not satisfy the configured security requirements.
    InsufficientSecurity,
    /// A procedure timed out.
    Timeout,
}

impl From<bt_classic_core::Error> for Error {
    fn from(error: bt_classic_core::Error) -> Self {
        Self::Core(error)
    }
}

impl From<ProtocolError> for Error {
    fn from(error: ProtocolError) -> Self {
        Self::Malformed(error)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Core(error) => write!(f, "core error: {error}"),
            Self::Malformed(error) => write!(f, "avdtp error: {error:?}"),
            Self::InvalidParameter => f.write_str("invalid parameter"),
            Self::NoResources => f.write_str("out of resources"),
            Self::WouldBlock => f.write_str("operation would block"),
            Self::NotFound => f.write_str("not found"),
            Self::UnexpectedState => f.write_str("unexpected state"),
            Self::Unsupported => f.write_str("unsupported operation"),
            Self::InsufficientSecurity => f.write_str("insufficient link security"),
            Self::Timeout => f.write_str("timed out"),
        }
    }
}

impl core::error::Error for Error {}
