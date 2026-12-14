//! Public PAN configuration, state, and events.

use bt_classic_core::{L2capChannelParams, PsmPolicy, SecurityRequirements};
use bt_core::{ConnHandle, Duration, Status};

use crate::bnep::{self, EthernetFrame, FilterResponse, PanRole, SetupResponse};
use crate::error::Error;

/// The public PAN connection state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum PanState {
    /// No link or BNEP channel is active.
    Idle,
    /// `connect` was requested and the ACL handle is unknown.
    WaitingForLink,
    /// The link must satisfy the configured security policy first.
    WaitingForSecurity,
    /// SDP discovery of the peer's PAN service is in progress.
    Discovering,
    /// The BNEP L2CAP channel is opening.
    Connecting,
    /// The BNEP setup connection handshake is in progress.
    SettingUp,
    /// The BNEP channel is ready for Ethernet frames.
    Connected,
    /// The BNEP channel is being torn down.
    Disconnecting,
}

/// PAN facade configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PanConfig {
    /// The local PAN role advertised in the BNEP setup handshake.
    pub role: PanRole,
    /// The peer role searched when [`super::Pan::connect`] initiates a
    /// connection. It is unused by an acceptor.
    pub peer_role: PanRole,
    /// Required link security, or `None` to accept any link.
    pub security: Option<SecurityRequirements>,
    /// BNEP L2CAP channel parameters.
    pub params: L2capChannelParams,
    /// Maximum SDP response size requested during discovery.
    pub sdp_max_bytes: u16,
    /// Time to wait for discovery, the L2CAP channel, or the BNEP setup
    /// handshake.
    pub connect_timeout: Duration,
}

impl PanConfig {
    /// The default configuration: a PAN user connecting to a NAP.
    pub const DEFAULT: Self = Self {
        role: PanRole::Panu,
        peer_role: PanRole::Nap,
        security: None,
        params: L2capChannelParams::basic(bnep::MTU),
        sdp_max_bytes: 672,
        connect_timeout: Duration::from_secs(15),
    };

    /// Returns the PSM policy used for the BNEP channel.
    #[must_use]
    pub const fn psm_policy(&self) -> PsmPolicy {
        let mut policy = PsmPolicy::from_channel_params(self.params);
        if let Some(security) = self.security {
            policy.security = security;
        }
        policy
    }

    /// Validates the configuration.
    pub fn validate(self) -> Result<(), Error> {
        if self.sdp_max_bytes < 16 {
            return Err(Error::InvalidParameter);
        }
        Ok(())
    }
}

impl Default for PanConfig {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// An application-visible PAN event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PanEvent<'a> {
    /// The BNEP setup handshake completed.
    Connected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The peer's PAN role.
        peer_role: PanRole,
    },
    /// An Ethernet frame arrived.
    Frame {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The decoded frame. A compressed header's omitted destination is
        /// filled with the local BD_ADDR and its omitted source with the
        /// remote BD_ADDR, both as Ethernet MAC addresses.
        frame: EthernetFrame<'a>,
    },
    /// The peer's network-type or multicast filter changed.
    FilterChanged {
        /// ACL connection handle.
        handle: ConnHandle,
    },
    /// The peer answered one of our filter requests.
    FilterResponse {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Whether this is a multicast filter response.
        multicast: bool,
        /// The peer's response code.
        code: FilterResponse,
    },
    /// The BNEP setup handshake failed.
    SetupFailed {
        /// ACL connection handle.
        handle: ConnHandle,
        /// The failure or the peer's response code.
        code: SetupResponse,
    },
    /// The BNEP connection closed.
    Disconnected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Close reason.
        reason: Status,
    },
    /// The link does not satisfy the configured security policy.
    SecurityRequired {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Missing requirements.
        requirements: SecurityRequirements,
    },
    /// A recoverable or terminal profile error.
    Error(Error),
}
