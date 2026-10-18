//! SDP error codes and client-side error conditions.

use core::fmt;

/// An SDP protocol error code or a local transaction failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum SdpError {
    /// The SDP version is not supported.
    InvalidSdpVersion,
    /// The requested service record handle does not exist.
    InvalidServiceRecordHandle,
    /// The request was not syntactically valid.
    InvalidRequestSyntax,
    /// The PDU or a length field was inconsistent.
    InvalidPduSize,
    /// The continuation state is unknown or malformed.
    InvalidContinuationState,
    /// The server could not satisfy the request with its resources.
    InsufficientResources,
    /// The underlying L2CAP channel was closed.
    ConnectionClosed,
    /// The transaction timed out.
    Timeout,
    /// A malformed response was received.
    Malformed,
    /// The operation is not supported.
    Unsupported,
    /// A stack resource was exhausted.
    NoResources,
}

impl SdpError {
    /// Returns the wire error code for protocol errors, or `0xffff` for local
    /// client conditions that are never sent on the wire.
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

impl core::error::Error for SdpError {}

impl fmt::Display for SdpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidSdpVersion => "invalid SDP version",
            Self::InvalidServiceRecordHandle => "invalid service record handle",
            Self::InvalidRequestSyntax => "invalid request syntax",
            Self::InvalidPduSize => "invalid PDU size",
            Self::InvalidContinuationState => "invalid continuation state",
            Self::InsufficientResources => "insufficient resources",
            Self::ConnectionClosed => "connection closed",
            Self::Timeout => "SDP request timed out",
            Self::Malformed => "malformed SDP response",
            Self::Unsupported => "unsupported SDP operation",
            Self::NoResources => "out of resources",
        })
    }
}
