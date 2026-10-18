//! Logical Link Control and Adaptation Protocol (basic mode).
//!
//! This module provides the public L2CAP value types. The per-stack state
//! machine is driven by [`crate::Stack`]:
//!
//! - the signaling channel (`CID 0x0001`) with request/response matching,
//! - dynamic connection-oriented channels in basic mode,
//! - a bounded PSM registry,
//! - segmentation and reassembly across the HCI ACL MTU.
//!
//! Only one L2CAP PDU per channel is buffered in each direction. The
//! application is notified through [`crate::Event`] variants.

pub(crate) mod signal;
pub(crate) mod state;

pub(crate) use state::{Effects, L2capEvent, L2capState};

use crate::addr::ConnHandle;
use crate::gap::SecurityRequirements;

/// The fixed signaling channel identifier.
pub const SIGNALING_CID: u16 = 0x0001;

/// The first dynamically assigned channel identifier.
pub const MIN_DYNAMIC_CID: u16 = 0x0040;

/// The default L2CAP MTU used when an endpoint does not advertise one.
pub const DEFAULT_MTU: u16 = 672;

/// The minimum L2CAP MTU required by the specification.
pub const MIN_MTU: u16 = 48;

/// A local L2CAP channel identifier.
///
/// Only dynamically allocated connection-oriented channels are exposed to the
/// application; the signaling channel is handled internally.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ChannelId(u16);

impl ChannelId {
    /// Creates a channel identifier if `raw` is in the dynamic range.
    ///
    /// Returns `None` for zero, the signaling channel, and other reserved
    /// identifiers.
    pub const fn new(raw: u16) -> Option<Self> {
        if raw >= MIN_DYNAMIC_CID {
            Some(Self(raw))
        } else {
            None
        }
    }

    pub(crate) const fn from_raw(raw: u16) -> Self {
        Self(raw)
    }

    /// Returns the raw 16-bit channel identifier.
    pub const fn raw(self) -> u16 {
        self.0
    }
}

impl core::fmt::Debug for ChannelId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "ChannelId(0x{:04x})", self.0)
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for ChannelId {
    fn format(&self, f: defmt::Formatter<'_>) {
        defmt::write!(f, "ChannelId(0x{=u16:04x})", self.0);
    }
}

/// Policy for an incoming connection request to a registered PSM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct PsmPolicy {
    /// Accept matching incoming channels without application involvement.
    ///
    /// When `false`, the stack emits
    /// [`crate::Event::L2capChannelRequest`] and waits for
    /// [`crate::Stack::l2cap_accept`] or [`crate::Stack::l2cap_reject`].
    pub auto_accept: bool,
    /// Security properties required before the channel is accepted or opened.
    pub security: SecurityRequirements,
    /// Local receive MTU advertised in the configuration procedure.
    ///
    /// The value is clamped to the stack's `L2CAP_MTU` capacity and to the
    /// specification minimum of 48 octets.
    pub mtu: u16,
}

impl PsmPolicy {
    /// Creates a policy with an explicit MTU and no security requirements.
    pub const fn new(auto_accept: bool, mtu: u16) -> Self {
        Self {
            auto_accept,
            security: SecurityRequirements::NONE,
            mtu,
        }
    }

    /// Sets the security requirements for the service.
    pub const fn with_security(mut self, security: SecurityRequirements) -> Self {
        self.security = security;
        self
    }

    /// Creates an auto-accept policy.
    pub const fn accepting(mtu: u16) -> Self {
        Self::new(true, mtu)
    }

    /// Creates a manual-accept policy.
    pub const fn manual(mtu: u16) -> Self {
        Self::new(false, mtu)
    }
}

impl Default for PsmPolicy {
    fn default() -> Self {
        Self {
            auto_accept: false,
            security: SecurityRequirements::NONE,
            mtu: DEFAULT_MTU,
        }
    }
}

/// The result code carried in an L2CAP Connection Response.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[repr(u16)]
pub enum ConnectionResult {
    /// The connection was accepted.
    Success = 0x0000,
    /// The connection is pending; a final response will follow.
    Pending = 0x0001,
    /// The PSM is not supported.
    PsmNotSupported = 0x0002,
    /// The request was rejected for security reasons.
    SecurityBlock = 0x0003,
    /// No channel resources are available.
    NoResourcesAvailable = 0x0004,
    /// The source CID is not valid.
    InvalidSourceCid = 0x0005,
    /// The source CID is already in use.
    SourceCidAlreadyAllocated = 0x0006,
}

/// The state of a connection-oriented L2CAP channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum ChannelState {
    /// An inbound connection request is waiting for the application.
    WaitConnect,
    /// An outbound connection request is waiting for a response.
    WaitConnectRsp,
    /// The channel is exchanging configuration parameters.
    Config,
    /// The channel is open and can carry SDUs.
    Open,
    /// A disconnect request is outstanding.
    WaitDisconnect,
    /// The channel has been closed locally. Closed channels are removed from
    /// the table and are never returned by the accessors.
    Closed,
}

/// A snapshot of a connection-oriented L2CAP channel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct ChannelInfo {
    /// ACL connection handle.
    pub handle: ConnHandle,
    /// Local channel identifier.
    pub local_cid: ChannelId,
    /// Peer channel identifier, once it is known.
    pub remote_cid: Option<u16>,
    /// Protocol/service multiplexer value.
    pub psm: u16,
    /// Current channel state.
    pub state: ChannelState,
    /// Local receive MTU advertised to the peer.
    pub local_mtu: u16,
    /// Peer receive MTU, once it has been advertised.
    pub remote_mtu: Option<u16>,
}

impl ConnectionResult {
    /// Decodes a result code.
    pub const fn from_raw(value: u16) -> Option<Self> {
        match value {
            0x0000 => Some(Self::Success),
            0x0001 => Some(Self::Pending),
            0x0002 => Some(Self::PsmNotSupported),
            0x0003 => Some(Self::SecurityBlock),
            0x0004 => Some(Self::NoResourcesAvailable),
            0x0005 => Some(Self::InvalidSourceCid),
            0x0006 => Some(Self::SourceCidAlreadyAllocated),
            _ => None,
        }
    }

    /// Returns the raw result code.
    pub const fn as_raw(self) -> u16 {
        self as u16
    }

    pub(crate) const fn status(self) -> crate::hci::Status {
        use crate::hci::Status;

        match self {
            Self::Success | Self::Pending => Status::SUCCESS,
            Self::PsmNotSupported => Status::UNSUPPORTED_FEATURE,
            Self::SecurityBlock => Status::INSUFFICIENT_SECURITY,
            Self::NoResourcesAvailable => Status::MEMORY_CAPACITY_EXCEEDED,
            Self::InvalidSourceCid | Self::SourceCidAlreadyAllocated => {
                Status::INVALID_HCI_COMMAND_PARAMETERS
            }
        }
    }
}
