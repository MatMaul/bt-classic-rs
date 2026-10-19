//! AVDTP signaling and stream endpoints.
//!
//! The module is deliberately codec-agnostic. Media codec capabilities are
//! represented as opaque, bounded service-capability blobs.

pub mod sep;
pub mod signal;
pub mod state;

pub use sep::{
    Capabilities, LocalSep, MAX_CAPABILITY_LEN, MAX_LOCAL_SEPS, MAX_REMOTE_SEPS, MediaType,
    RemoteSep, SepType, StreamState,
};
pub use signal::{
    AVDTP_PSM, Body, Header, MAX_SIGNAL_MESSAGE, MAX_SIGNAL_PACKET, MessageType, PacketType,
    ProtocolError, SepInfo, SignalId, SignalPacket,
};
pub use state::{
    Action, Counters, Event, Input, MAX_ACTIONS, MAX_EVENTS, Session, SessionConfig, StreamInfo,
};
