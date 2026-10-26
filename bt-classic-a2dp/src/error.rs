//! Errors produced by the A2DP profile.

use core::fmt;

use crate::avdtp::signal::ProtocolError;
use crate::rtp::RtpError;

/// An error produced by an A2DP/AVDTP operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Error {
    /// The core rejected the request or reported a protocol error.
    Core(bt_classic_core::Error),
    /// An AVDTP packet was malformed.
    Malformed(ProtocolError),
    /// An RTP packet was malformed.
    Rtp(RtpError),
    /// The SBC codec rejected the data or configuration.
    Sbc(bt_classic_sbc::Error),
    /// An SDP transaction failed.
    Sdp(bt_classic_core::SdpError),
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
    /// The peer rejected a signaling command.
    Rejected(ProtocolError),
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

impl From<RtpError> for Error {
    fn from(error: RtpError) -> Self {
        Self::Rtp(error)
    }
}

impl From<bt_classic_sbc::Error> for Error {
    fn from(error: bt_classic_sbc::Error) -> Self {
        Self::Sbc(error)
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
            bt_classic_core::sdp::DiscoveryError::Malformed => {
                Self::Malformed(ProtocolError::BadPayloadFormat)
            }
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
            Self::Malformed(error) => write!(f, "avdtp error: {error:?}"),
            Self::Rtp(error) => write!(f, "rtp error: {error}"),
            Self::Sbc(error) => write!(f, "sbc error: {error:?}"),
            Self::Sdp(error) => write!(f, "sdp error: {error:?}"),
            Self::InvalidParameter => f.write_str("invalid parameter"),
            Self::NoResources => f.write_str("out of resources"),
            Self::WouldBlock => f.write_str("operation would block"),
            Self::NotFound => f.write_str("not found"),
            Self::UnexpectedState => f.write_str("unexpected state"),
            Self::Rejected(error) => write!(f, "peer rejected the request: {error:?}"),
            Self::Unsupported => f.write_str("unsupported operation"),
            Self::InsufficientSecurity => f.write_str("insufficient link security"),
            Self::Timeout => f.write_str("timed out"),
        }
    }
}

impl core::error::Error for Error {}
