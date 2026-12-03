//! Errors produced by the OBEX/GOEP and BIP layers.

use crate::packet::ResponseCode;

/// An error produced by an OBEX/GOEP or BIP operation.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, derive_more::Display, derive_more::From, derive_more::Error,
)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Error {
    /// The core rejected the request or reported a protocol error.
    #[display("core error: {_0}")]
    Core(bt_classic_core::Error),
    /// An SDP transaction failed.
    #[display("sdp error: {_0}")]
    Sdp(bt_classic_core::SdpError),
    /// An OBEX packet or header was malformed.
    #[display("malformed OBEX packet")]
    Malformed,
    /// A parameter is outside its protocol-defined range.
    #[display("invalid parameter")]
    InvalidParameter,
    /// A bounded queue, table, or buffer is full.
    #[display("out of resources")]
    NoResources,
    /// The operation cannot proceed until queued output is delivered.
    #[display("operation would block")]
    WouldBlock,
    /// The requested channel, header, or operation does not exist.
    #[display("not found")]
    NotFound,
    /// The requested operation does not apply in the current state.
    #[display("unexpected state")]
    UnexpectedState,
    /// The requested feature is not implemented.
    #[display("unsupported operation")]
    Unsupported,
    /// The RFCOMM bearer rejected the operation.
    #[display("rfcomm error: {_0}")]
    Rfcomm(bt_classic_rfcomm::Error),
    /// The link does not satisfy the configured security requirements.
    #[display("insufficient link security")]
    InsufficientSecurity,
    /// A procedure timed out.
    #[display("timed out")]
    Timeout,
    /// The peer answered with an unsuccessful OBEX response.
    #[display("OBEX response {_0}")]
    #[from(skip)]
    #[error(ignore)]
    Response(ResponseCode),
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
