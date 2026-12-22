//! Errors produced by the A2DP profile.

use crate::avdtp::signal::ProtocolError;
use crate::rtp::RtpError;

/// An error produced by an A2DP/AVDTP operation.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, derive_more::Display, derive_more::From, derive_more::Error,
)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Error {
    /// The core rejected the request or reported a protocol error.
    #[display("core error: {_0}")]
    Core(bt_core::Error),
    /// An AVDTP packet was malformed.
    #[display("avdtp error: {_0}")]
    Malformed(ProtocolError),
    /// An RTP packet was malformed.
    #[display("rtp error: {_0}")]
    Rtp(RtpError),
    /// The SBC codec rejected the data or configuration.
    #[display("sbc error: {_0}")]
    Sbc(bt_classic_sbc::Error),
    /// The SBC capability configuration was invalid or unsupported.
    #[display("sbc configuration error: {_0}")]
    SbcConfiguration(bt_classic_sbc::ConfigurationError),
    /// An SDP transaction failed.
    #[display("sdp error: {_0}")]
    Sdp(bt_classic_core::SdpError),
    /// A parameter is outside its protocol-defined range.
    #[display("invalid parameter")]
    InvalidParameter,
    /// A bounded queue, table, or buffer is full.
    #[display("out of resources")]
    NoResources,
    /// The operation cannot proceed until queued output is delivered.
    #[display("operation would block")]
    WouldBlock,
    /// The requested endpoint, channel, or operation does not exist.
    #[display("not found")]
    NotFound,
    /// The operation is not valid in the current session state.
    #[display("unexpected state")]
    UnexpectedState,
    /// The peer rejected a signaling command.
    #[display("peer rejected the request: {_0}")]
    #[from(skip)]
    Rejected(ProtocolError),
    /// The requested feature is not implemented.
    #[display("unsupported operation")]
    Unsupported,
    /// The peer did not negotiate Delay Reporting for the active stream.
    #[display("delay reporting not negotiated")]
    DelayNotNegotiated,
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
                Self::Malformed(ProtocolError::BadPayloadFormat)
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
    /// A [`Self::WouldBlock`] error, or a core [`bt_core::Error::WouldBlock`]
    /// wrapped in [`Self::Core`], means the caller must first drain queued
    /// output. [`bt_classic_core::PendingActions`] retries these automatically.
    #[must_use]
    pub const fn is_would_block(self) -> bool {
        matches!(self, Self::WouldBlock)
            || matches!(self, Self::Core(error) if error.is_would_block())
    }
}
