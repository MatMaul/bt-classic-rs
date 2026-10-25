//! Errors produced by the RFCOMM profile.

use core::fmt;

/// An error produced while coding or parsing an RFCOMM frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum FrameError {
    /// More bytes are needed to complete the frame.
    Incomplete,
    /// The frame is shorter than its smallest possible form.
    TooShort,
    /// The address octet has an invalid EA bit or DLCI.
    InvalidAddress,
    /// The length field is invalid or too large.
    InvalidLength,
    /// The control field is not a supported frame type.
    InvalidControl,
    /// The frame check sequence does not match.
    BadFcs,
    /// An MCC command is malformed.
    InvalidMcc,
    /// The output buffer is too small for the encoded frame.
    BufferTooSmall,
    /// A value is outside its protocol-defined range.
    InvalidParameter,
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete => f.write_str("incomplete frame"),
            Self::TooShort => f.write_str("frame is too short"),
            Self::InvalidAddress => f.write_str("invalid frame address"),
            Self::InvalidLength => f.write_str("invalid frame length"),
            Self::InvalidControl => f.write_str("invalid frame control field"),
            Self::BadFcs => f.write_str("bad frame check sequence"),
            Self::InvalidMcc => f.write_str("invalid MCC command"),
            Self::BufferTooSmall => f.write_str("output buffer is too small"),
            Self::InvalidParameter => f.write_str("invalid parameter"),
        }
    }
}

impl core::error::Error for FrameError {}

/// An error produced by an RFCOMM operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum Error {
    /// The core rejected the request or reported a protocol error.
    Core(bt_classic_core::Error),
    /// A frame or MCC command was malformed.
    Frame(FrameError),
    /// A parameter is outside its protocol-defined range.
    InvalidParameter,
    /// A bounded queue, table, or buffer is full.
    NoResources,
    /// The operation cannot proceed until queued output is delivered.
    WouldBlock,
    /// The requested DLC or channel does not exist.
    NotFound,
    /// The requested operation does not apply in the current state.
    UnexpectedState,
    /// The peer violated the RFCOMM protocol.
    Protocol,
    /// A procedure timed out.
    Timeout,
}

impl From<bt_classic_core::Error> for Error {
    fn from(error: bt_classic_core::Error) -> Self {
        Self::Core(error)
    }
}

impl From<FrameError> for Error {
    fn from(error: FrameError) -> Self {
        Self::Frame(error)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Core(error) => write!(f, "core error: {error}"),
            Self::Frame(error) => write!(f, "rfcomm frame error: {error}"),
            Self::InvalidParameter => f.write_str("invalid parameter"),
            Self::NoResources => f.write_str("out of resources"),
            Self::WouldBlock => f.write_str("operation would block"),
            Self::NotFound => f.write_str("not found"),
            Self::UnexpectedState => f.write_str("unexpected state"),
            Self::Protocol => f.write_str("rfcomm protocol error"),
            Self::Timeout => f.write_str("timed out"),
        }
    }
}

impl core::error::Error for Error {}
