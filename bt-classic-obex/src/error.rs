//! Errors produced by the OBEX/GOEP and BIP layers.

use core::fmt;

use crate::packet::ResponseCode;

/// An error produced by an OBEX/GOEP or BIP operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Error {
    /// The core rejected the request or reported a protocol error.
    Core(bt_classic_core::Error),
    /// An SDP transaction failed.
    Sdp(bt_classic_core::SdpError),
    /// An OBEX packet or header was malformed.
    Malformed,
    /// A parameter is outside its protocol-defined range.
    InvalidParameter,
    /// A bounded queue, table, or buffer is full.
    NoResources,
    /// The operation cannot proceed until queued output is delivered.
    WouldBlock,
    /// The requested channel, header, or operation does not exist.
    NotFound,
    /// The requested operation does not apply in the current state.
    UnexpectedState,
    /// The requested feature is not implemented.
    Unsupported,
    /// The link does not satisfy the configured security requirements.
    InsufficientSecurity,
    /// A procedure timed out.
    Timeout,
    /// The peer answered with an unsuccessful OBEX response.
    Response(ResponseCode),
}

impl From<bt_classic_core::Error> for Error {
    fn from(error: bt_classic_core::Error) -> Self {
        Self::Core(error)
    }
}

impl From<bt_classic_core::SdpError> for Error {
    fn from(error: bt_classic_core::SdpError) -> Self {
        Self::Sdp(error)
    }
}

impl From<bt_classic_core::sdp::DiscoveryError> for Error {
    fn from(error: bt_classic_core::sdp::DiscoveryError) -> Self {
        match error {
            bt_classic_core::sdp::DiscoveryError::NotFound => Self::NotFound,
            bt_classic_core::sdp::DiscoveryError::Malformed => Self::Malformed,
            bt_classic_core::sdp::DiscoveryError::Sdp(error) => Self::Sdp(error),
            bt_classic_core::sdp::DiscoveryError::UnexpectedState => Self::UnexpectedState,
            bt_classic_core::sdp::DiscoveryError::NoResources => Self::NoResources,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Core(error) => write!(f, "core error: {error}"),
            Self::Sdp(error) => write!(f, "sdp error: {error:?}"),
            Self::Malformed => f.write_str("malformed OBEX packet"),
            Self::InvalidParameter => f.write_str("invalid parameter"),
            Self::NoResources => f.write_str("out of resources"),
            Self::WouldBlock => f.write_str("operation would block"),
            Self::NotFound => f.write_str("not found"),
            Self::UnexpectedState => f.write_str("unexpected state"),
            Self::Unsupported => f.write_str("unsupported operation"),
            Self::InsufficientSecurity => f.write_str("insufficient link security"),
            Self::Timeout => f.write_str("timed out"),
            Self::Response(code) => write!(f, "OBEX response {code:?}"),
        }
    }
}

impl core::error::Error for Error {}

/// Alias using the implementation-plan name.
pub type ObexError = Error;
