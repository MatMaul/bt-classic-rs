//! Public SPP configuration, state, and events.

use bt_classic_core::SecurityRequirements;
use bt_classic_rfcomm::{RfcommConfig, ServerChannel};
use bt_core::{ConnHandle, Status};

use crate::error::Error;

/// The public SPP connection state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum SppState {
    /// No link or service connection is active.
    Idle,
    /// `connect` or `listen` was requested and the ACL handle is unknown.
    WaitingForLink,
    /// The link must satisfy the configured security policy first.
    WaitingForSecurity,
    /// SDP discovery of the peer's Serial Port service is in progress.
    Discovering,
    /// The RFCOMM multiplexer and DLC are opening.
    Connecting,
    /// The server is waiting for an inbound RFCOMM connection.
    Listening,
    /// The RFCOMM data channel is open.
    Connected,
    /// The data channel or multiplexer is being torn down.
    Disconnecting,
}

/// SPP session configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SppConfig {
    /// Required link security, or `None` to accept any link.
    pub security: Option<SecurityRequirements>,
    /// RFCOMM server channel advertised by a server.
    ///
    /// A client uses the channel discovered through SDP. This value is only
    /// the local listening channel unless [`super::Spp::connect_channel`] is
    /// used.
    pub server_channel: ServerChannel,
    /// RFCOMM multiplexer, frame, credit, and timer configuration.
    ///
    /// [`RfcommConfig::auto_accept`] controls whether an SPP server accepts an
    /// inbound data channel immediately or reports
    /// [`SppEvent::Incoming`] for the application to answer with
    /// [`super::Spp::accept`] or [`super::Spp::reject`]. The default SPP
    /// configuration enables it.
    pub rfcomm: RfcommConfig,
    /// Maximum SDP response size requested during discovery.
    pub sdp_max_bytes: u16,
}

impl Default for SppConfig {
    fn default() -> Self {
        Self {
            security: None,
            server_channel: ServerChannel::new(1).unwrap(),
            rfcomm: RfcommConfig {
                auto_accept: true,
                ..RfcommConfig::default()
            },
            sdp_max_bytes: 672,
        }
    }
}

impl SppConfig {
    /// Creates a server configuration that listens on `server_channel`.
    #[must_use]
    pub fn server(server_channel: ServerChannel) -> Self {
        Self {
            server_channel,
            ..Self::default()
        }
    }

    /// Returns the configuration with the given link-security policy.
    #[must_use]
    pub const fn with_security(mut self, security: Option<SecurityRequirements>) -> Self {
        self.security = security;
        self
    }

    /// Validates the configuration.
    pub fn validate(self) -> Result<(), Error> {
        if self.sdp_max_bytes < 16 {
            return Err(Error::InvalidParameter);
        }
        self.rfcomm.validate()?;
        Ok(())
    }
}

/// An application-visible SPP event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SppEvent<'a> {
    /// The RFCOMM data channel is open.
    Connected {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Open RFCOMM DLCI.
        dlci: u8,
        /// RFCOMM server channel carried by the DLCI.
        server_channel: ServerChannel,
    },
    /// An inbound data channel is waiting for [`super::Spp::accept`] or
    /// [`super::Spp::reject`].
    ///
    /// This event is only emitted when
    /// [`SppConfig::rfcomm`] leaves `auto_accept` disabled.
    Incoming {
        /// ACL connection handle.
        handle: ConnHandle,
        /// Incoming RFCOMM DLCI.
        dlci: u8,
        /// RFCOMM server channel carried by the DLCI.
        server_channel: ServerChannel,
    },
    /// Data was received on the serial port.
    Data {
        /// ACL connection handle.
        handle: ConnHandle,
        /// RFCOMM DLCI.
        dlci: u8,
        /// Payload bytes. Large frames are split across several events.
        data: &'a [u8],
    },
    /// The transmit buffer has room again after a partial or blocked write.
    WriteReady {
        /// ACL connection handle.
        handle: ConnHandle,
        /// RFCOMM DLCI.
        dlci: u8,
    },
    /// The serial-port connection closed.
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
