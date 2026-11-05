//! Errors produced by the RFCOMM profile.

/// An error produced while coding or parsing an RFCOMM frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq, derive_more::Display, derive_more::Error)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum FrameError {
    /// More bytes are needed to complete the frame.
    #[display("incomplete frame")]
    Incomplete,
    /// The frame is shorter than its smallest possible form.
    #[display("frame is too short")]
    TooShort,
    /// The address octet has an invalid EA bit or DLCI.
    #[display("invalid frame address")]
    InvalidAddress,
    /// The length field is invalid or too large.
    #[display("invalid frame length")]
    InvalidLength,
    /// The control field is not a supported frame type.
    #[display("invalid frame control field")]
    InvalidControl,
    /// The frame check sequence does not match.
    #[display("bad frame check sequence")]
    BadFcs,
    /// An MCC command is malformed.
    #[display("invalid MCC command")]
    InvalidMcc,
    /// The output buffer is too small for the encoded frame.
    #[display("output buffer is too small")]
    BufferTooSmall,
    /// A value is outside its protocol-defined range.
    #[display("invalid parameter")]
    InvalidParameter,
}

/// An error produced by an RFCOMM operation.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, derive_more::Display, derive_more::From, derive_more::Error,
)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Error {
    /// The core rejected the request or reported a protocol error.
    #[display("core error: {_0}")]
    Core(bt_classic_core::Error),
    /// A frame or MCC command was malformed.
    #[display("rfcomm frame error: {_0}")]
    Frame(FrameError),
    /// A parameter is outside its protocol-defined range.
    #[display("invalid parameter")]
    InvalidParameter,
    /// A bounded queue, table, or buffer is full.
    #[display("out of resources")]
    NoResources,
    /// The operation cannot proceed until queued output is delivered.
    #[display("operation would block")]
    WouldBlock,
    /// The requested DLC or channel does not exist.
    #[display("not found")]
    NotFound,
    /// The requested operation does not apply in the current state.
    #[display("unexpected state")]
    UnexpectedState,
    /// The peer violated the RFCOMM protocol.
    #[display("rfcomm protocol error")]
    Protocol,
    /// A procedure timed out.
    #[display("timed out")]
    Timeout,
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
