//! Errors produced by the AVCTP and AVRCP layers.

use core::fmt;

use crate::avc::AvcError;
use crate::avctp::AvctpError;
use crate::pdu::PduError;

/// An error produced by an AVCTP/AVRCP operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Error {
    /// The core rejected the request or reported a protocol error.
    Core(bt_classic_core::Error),
    /// An AVCTP frame or reassembly was malformed.
    Avctp(AvctpError),
    /// An AV/C frame was malformed.
    Avc(AvcError),
    /// An AVRCP PDU was malformed or could not be encoded.
    Pdu(PduError),
    /// An SDP transaction failed.
    Sdp(bt_classic_core::SdpError),
    /// The OBEX/GOEP or BIP cover-art transport failed.
    Obex(bt_classic_obex::Error),
    /// A parameter is outside its protocol-defined range.
    InvalidParameter,
    /// A bounded queue, table, or buffer is full.
    NoResources,
    /// The operation cannot proceed until queued output is delivered.
    WouldBlock,
    /// The requested channel or transaction does not exist.
    NotFound,
    /// The requested operation does not apply in the current state.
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

impl From<AvctpError> for Error {
    fn from(error: AvctpError) -> Self {
        Self::Avctp(error)
    }
}

impl From<AvcError> for Error {
    fn from(error: AvcError) -> Self {
        Self::Avc(error)
    }
}

impl From<PduError> for Error {
    fn from(error: PduError) -> Self {
        Self::Pdu(error)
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

impl From<bt_classic_obex::Error> for Error {
    fn from(error: bt_classic_obex::Error) -> Self {
        Self::Obex(error)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Core(error) => write!(f, "core error: {error}"),
            Self::Avctp(error) => write!(f, "avctp error: {error}"),
            Self::Avc(error) => write!(f, "avc error: {error}"),
            Self::Pdu(error) => write!(f, "avrcp pdu error: {error}"),
            Self::Sdp(error) => write!(f, "sdp error: {error:?}"),
            Self::Obex(error) => write!(f, "cover art error: {error}"),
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
