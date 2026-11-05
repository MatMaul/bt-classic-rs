//! Errors produced by the AVCTP and AVRCP layers.

use crate::avc::AvcError;
use crate::avctp::AvctpError;
use crate::pdu::PduError;

/// An error produced by an AVCTP/AVRCP operation.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, derive_more::Display, derive_more::From, derive_more::Error,
)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Error {
    /// The core rejected the request or reported a protocol error.
    #[display("core error: {_0}")]
    Core(bt_classic_core::Error),
    /// An AVCTP frame or reassembly was malformed.
    #[display("avctp error: {_0}")]
    Avctp(AvctpError),
    /// An AV/C frame was malformed.
    #[display("avc error: {_0}")]
    Avc(AvcError),
    /// An AVRCP PDU was malformed or could not be encoded.
    #[display("avrcp pdu error: {_0}")]
    Pdu(PduError),
    /// An SDP transaction failed.
    #[display("sdp error: {_0}")]
    Sdp(bt_classic_core::SdpError),
    /// The OBEX/GOEP or BIP cover-art transport failed.
    #[display("cover art error: {_0}")]
    Obex(bt_classic_obex::Error),
    /// A parameter is outside its protocol-defined range.
    #[display("invalid parameter")]
    InvalidParameter,
    /// A bounded queue, table, or buffer is full.
    #[display("out of resources")]
    NoResources,
    /// The operation cannot proceed until queued output is delivered.
    #[display("operation would block")]
    WouldBlock,
    /// The requested channel or transaction does not exist.
    #[display("not found")]
    NotFound,
    /// The requested operation does not apply in the current state.
    #[display("unexpected state")]
    UnexpectedState,
    /// The requested feature is not implemented.
    #[display("unsupported operation")]
    Unsupported,
    /// The link does not satisfy the configured security requirements.
    #[display("insufficient link security")]
    InsufficientSecurity,
    /// A procedure timed out.
    #[display("timed out")]
    Timeout,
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

impl Error {
    /// Returns whether the same operation may succeed if retried later.
    ///
    /// A [`Self::WouldBlock`] error, or a core [`bt_classic_core::Error::WouldBlock`]
    /// wrapped in [`Self::Core`], means the caller must first drain queued
    /// output. [`bt_classic_core::PendingActions`] retries these automatically.
    #[must_use]
    pub const fn is_would_block(self) -> bool {
        matches!(self, Self::WouldBlock)
            || matches!(self, Self::Core(error) if error.is_would_block())
    }
}
