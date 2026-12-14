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
    /// A wire error code the host does not recognise (reserved for future use,
    /// Vol 3 Part B §4.4.1).
    #[display("unknown SDP error 0x{_0:04x}")]
    #[error(ignore)]
    Unknown(u16),
    /// A stack resource was exhausted.
    #[display("out of resources")]
    NoResources,
}

/// A semantic error found while interpreting a decoded service record.
///
/// Unlike [`SdpError`], which reports wire-level transaction failures, this
/// type describes a record that is well-formed SDP but does not describe the
/// service a profile needs. Profile crates typically map it into their own
/// error type at the discovery boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, derive_more::Display, derive_more::Error)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum SdpRecordError {
    /// A required attribute is absent.
    #[display("missing SDP attribute 0x{_0:04x}")]
    #[error(ignore)]
    Missing(u16),
    /// An attribute is present but has the wrong data-element type.
    #[display("unexpected element type for SDP attribute 0x{_0:04x}")]
    #[error(ignore)]
    UnexpectedType(u16),
    /// The record is structurally malformed.
    #[display("malformed SDP record")]
    Malformed,
    /// No usable service record was found.
    #[display("SDP service not found")]
    NotFound,
    /// The record describes a service this implementation does not support.
    #[display("unsupported SDP service")]
    Unsupported,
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
            Self::Unknown(code) => code,
            Self::ConnectionClosed
            | Self::Timeout
            | Self::Malformed
            | Self::Unsupported
            | Self::NoResources => 0xffff,
        }
    }

    /// Decodes a defined wire error code.
    ///
    /// Reserved codes return `None`; use [`Self::Unknown`] to carry the raw
    /// value when the peer sends one.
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
