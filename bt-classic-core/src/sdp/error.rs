//! SDP error codes and client-side error conditions.

/// An SDP protocol error code or a local transaction failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, derive_more::Display, derive_more::Error)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum SdpError {
    /// The SDP version is not supported.
    #[display("invalid SDP version")]
    InvalidSdpVersion,
    /// The requested service record handle does not exist.
    #[display("invalid service record handle")]
    InvalidServiceRecordHandle,
    /// The request was not syntactically valid.
    #[display("invalid request syntax")]
    InvalidRequestSyntax,
    /// The PDU or a length field was inconsistent.
    #[display("invalid PDU size")]
    InvalidPduSize,
    /// The continuation state is unknown or malformed.
    #[display("invalid continuation state")]
    InvalidContinuationState,
    /// The server could not satisfy the request with its resources.
    #[display("insufficient resources")]
    InsufficientResources,
    /// The underlying L2CAP channel was closed.
    #[display("connection closed")]
    ConnectionClosed,
    /// The transaction timed out.
    #[display("SDP request timed out")]
    Timeout,
    /// A malformed response was received.
    #[display("malformed SDP response")]
    Malformed,
    /// The operation is not supported.
    #[display("unsupported SDP operation")]
    Unsupported,
    /// A stack resource was exhausted.
    #[display("out of resources")]
    NoResources,
}

impl SdpError {
    /// Returns the wire error code for protocol errors, or `0xffff` for local
    /// client conditions that are never sent on the wire.
    #[must_use]
    pub const fn as_raw(self) -> u16 {
        match self {
            Self::InvalidSdpVersion => 0x0001,
            Self::InvalidServiceRecordHandle => 0x0002,
            Self::InvalidRequestSyntax => 0x0003,
            Self::InvalidPduSize => 0x0004,
            Self::InvalidContinuationState => 0x0005,
            Self::InsufficientResources => 0x0006,
            Self::ConnectionClosed
            | Self::Timeout
            | Self::Malformed
            | Self::Unsupported
            | Self::NoResources => 0xffff,
        }
    }

    /// Decodes a wire error code.
    pub const fn from_raw(value: u16) -> Option<Self> {
        match value {
            0x0001 => Some(Self::InvalidSdpVersion),
            0x0002 => Some(Self::InvalidServiceRecordHandle),
            0x0003 => Some(Self::InvalidRequestSyntax),
            0x0004 => Some(Self::InvalidPduSize),
            0x0005 => Some(Self::InvalidContinuationState),
            0x0006 => Some(Self::InsufficientResources),
            _ => None,
        }
    }

    /// Returns whether this error has a defined wire representation.
    #[must_use]
    pub const fn is_protocol_error(self) -> bool {
        !matches!(
            self,
            Self::ConnectionClosed
                | Self::Timeout
                | Self::Malformed
                | Self::Unsupported
                | Self::NoResources
        )
    }
}
