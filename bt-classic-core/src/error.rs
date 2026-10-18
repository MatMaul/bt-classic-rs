//! Errors returned by the protocol core.

use core::fmt;

/// An error produced by a protocol operation or by malformed input.
///
/// Ingress errors are recoverable: a malformed packet is dropped and the stack
/// remains usable. Resource errors are reported so the caller can apply
/// backpressure or retry later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Error {
    /// The supplied output buffer is too small for the encoded packet.
    BufferTooSmall,
    /// An HCI, ACL, or protocol packet was truncated or otherwise invalid.
    Malformed,
    /// The event was well-formed but not valid in the current state.
    UnexpectedEvent,
    /// A parameter is out of range for the protocol field.
    InvalidParameter,
    /// A bounded queue, table, or buffer is full.
    NoResources,
    /// The operation cannot proceed until the caller drains output or input.
    WouldBlock,
    /// The stack has not completed initialization.
    NotInitialized,
    /// The stack is already initialized or initialization is in progress.
    AlreadyInitialized,
    /// The requested feature or command is not implemented by this core.
    Unsupported,
    /// The requested connection, channel, or procedure does not exist.
    NotFound,
    /// The link does not satisfy the security requirements of the operation.
    InsufficientSecurity,
    /// A procedure timed out.
    Timeout,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::BufferTooSmall => "output buffer too small",
            Self::Malformed => "malformed packet",
            Self::UnexpectedEvent => "unexpected event",
            Self::InvalidParameter => "invalid parameter",
            Self::NoResources => "out of resources",
            Self::WouldBlock => "operation would block",
            Self::NotInitialized => "stack is not initialized",
            Self::AlreadyInitialized => "stack is already initialized",
            Self::Unsupported => "unsupported operation",
            Self::NotFound => "not found",
            Self::InsufficientSecurity => "insufficient link security",
            Self::Timeout => "timed out",
        };
        f.write_str(text)
    }
}

impl core::error::Error for Error {}
