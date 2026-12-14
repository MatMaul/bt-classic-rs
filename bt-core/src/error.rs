//! Errors returned by the protocol core.

/// An error produced by a protocol operation or by malformed input.
///
/// Ingress errors are recoverable: a malformed packet is dropped and the stack
/// remains usable. Resource errors are reported so the caller can apply
/// backpressure or retry later.
#[derive(Clone, Copy, Debug, PartialEq, Eq, derive_more::Display, derive_more::Error)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Error {
    /// The supplied output buffer is too small for the encoded packet.
    #[display("output buffer too small")]
    BufferTooSmall,
    /// An HCI, ACL, or protocol packet was truncated or otherwise invalid.
    #[display("malformed packet")]
    Malformed,
    /// The event was well-formed but not valid in the current state.
    #[display("unexpected event")]
    UnexpectedEvent,
    /// A parameter is out of range for the protocol field.
    #[display("invalid parameter")]
    InvalidParameter,
    /// A bounded queue, table, or buffer is full.
    #[display("out of resources")]
    NoResources,
    /// The operation cannot proceed until the caller drains output or input.
    #[display("operation would block")]
    WouldBlock,
    /// The stack has not completed initialization.
    #[display("stack is not initialized")]
    NotInitialized,
    /// The stack is already initialized or initialization is in progress.
    #[display("stack is already initialized")]
    AlreadyInitialized,
    /// The requested feature or command is not implemented by this core.
    #[display("unsupported operation")]
    Unsupported,
    /// Another facade already owns the PSM or it is reserved by the core.
    #[display("PSM is already registered")]
    PsmInUse,
    /// The requested connection, channel, or procedure does not exist.
    #[display("not found")]
    NotFound,
    /// The operation targets a channel owned by another profile facade.
    #[display("channel is owned by another facade")]
    NotOwner,
    /// The link does not satisfy the security requirements of the operation.
    #[display("insufficient link security")]
    InsufficientSecurity,
    /// A procedure timed out.
    #[display("timed out")]
    Timeout,
}

impl Error {
    /// Returns whether the same operation may succeed if retried later.
    ///
    /// Only [`Self::WouldBlock`] is retryable in place: the caller must first
    /// drain queued output (or input). Higher layers provide a pending-action
    /// queue that does this automatically.
    #[must_use]
    pub const fn is_would_block(self) -> bool {
        matches!(self, Self::WouldBlock)
    }
}
