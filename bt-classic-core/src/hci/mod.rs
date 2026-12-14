//! HCI codec and packet helpers.
//!
//! Ingress is byte-oriented: event code plus parameter bytes, and ACL or
//! synchronous handle, flags, and payload. Egress commands are typed [`Command`]
//! values that can be encoded to raw HCI packet bytes. ACL and synchronous
//! egress is represented by the host's [`crate::host::AclTx`] and
//! [`crate::ScoTx`].

mod acl;
mod cmd;
pub mod codes;
pub mod event;
mod sco;

pub use acl::{AclHeader, AclPacket, BroadcastFlag, PbFlag};
pub use cmd::{
    Command, FlowControlEnable, InquiryMode, ScanActivity, ScanEnable, ScanType, ScoPcmIntParams,
};
pub use codes::{Reason, Status};
pub use event::{
    CompletedPackets, EncryptionEnabled, HciEvent, InquiryResult, InquiryResults,
    ReadEncryptionKeySizeComplete,
};
pub use sco::{PacketStatusFlag, ScoHeader, ScoPacket};
