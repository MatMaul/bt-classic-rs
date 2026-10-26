//! Errors produced by the HSP and HFP profiles.

use core::fmt;

use bt_classic_core::Status;

/// An error produced by a profile operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Error {
    /// The core rejected the request or reported a protocol error.
    Core(bt_classic_core::Error),
    /// The RFCOMM session rejected the request.
    Rfcomm(bt_classic_rfcomm::Error),
    /// An SDP transaction failed.
    Sdp(bt_classic_core::SdpError),
    /// A controller operation failed with `status`.
    Status(Status),
    /// A parameter is outside its protocol-defined range.
    InvalidParameter,
    /// A bounded queue, table, or buffer is full.
    NoResources,
    /// The operation cannot proceed until queued output is delivered.
    WouldBlock,
    /// The requested channel or DLC does not exist.
    NotFound,
    /// The requested operation does not apply in the current state.
    UnexpectedState,
    /// The peer violated the HSP protocol.
    Protocol,
    /// A procedure timed out.
    Timeout,
}

impl From<bt_classic_core::Error> for Error {
    fn from(error: bt_classic_core::Error) -> Self {
        Self::Core(error)
    }
}

impl From<bt_classic_rfcomm::Error> for Error {
    fn from(error: bt_classic_rfcomm::Error) -> Self {
        Self::Rfcomm(error)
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
                Self::Core(bt_classic_core::Error::Malformed)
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
            Self::Rfcomm(error) => write!(f, "rfcomm error: {error}"),
            Self::Sdp(error) => write!(f, "sdp error: {error}"),
            Self::Status(status) => write!(f, "controller status: {status}"),
            Self::InvalidParameter => f.write_str("invalid parameter"),
            Self::NoResources => f.write_str("out of resources"),
            Self::WouldBlock => f.write_str("operation would block"),
            Self::NotFound => f.write_str("not found"),
            Self::UnexpectedState => f.write_str("unexpected state"),
            Self::Protocol => f.write_str("profile protocol error"),
            Self::Timeout => f.write_str("timed out"),
        }
    }
}

impl core::error::Error for Error {}
