//! GAP local configuration types.
//!
//! Discovery, connection management, and security procedures are implemented
//! by [`crate::Host`].

use crate::addr::IoCapabilities;
use crate::gap::security::OobData;

/// Authentication requirement: general bonding, MITM protection not required.
///
/// Or with [`AUTH_REQUIREMENT_MITM`] to require MITM protection.
pub const AUTH_REQUIREMENT_BONDING: u8 = 0x04;
/// Authentication requirement: man-in-the-middle protection required.
///
/// Or with one of the bonding constants. This is HCI bit 0 of the
/// `Authentication_Requirements` parameter.
pub const AUTH_REQUIREMENT_MITM: u8 = 0x01;
/// Authentication requirement: dedicated bonding, MITM protection not required.
///
/// Or with [`AUTH_REQUIREMENT_MITM`] to require MITM protection. Do not combine
/// with [`AUTH_REQUIREMENT_BONDING`]; the HCI parameter has one bonding value.
pub const AUTH_REQUIREMENT_DEDICATED_BONDING: u8 = 0x02;

/// Whether controller pairing prompts are answered automatically or gated on
/// the application.
///
/// This is independent of [`SecurityConfig::auto_reply_io_capability`], which
/// only controls the IO capability stage. When authorization is
/// [`PairingAuthorization::AppDecision`], the first prompt of a pairing attempt
/// is held and reported as [`crate::Event::PairingRequest`] instead of being
/// answered, so the application can refuse a bond without changing how every
/// later stage is handled.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum PairingAuthorization {
    /// Answer pairing prompts without asking the application.
    #[default]
    Always,
    /// Report [`crate::Event::PairingRequest`] and wait for
    /// [`crate::Host::accept_pairing`] or [`crate::Host::reject_pairing`].
    AppDecision,
}

/// Security-related local configuration used by initialization and the HCI
/// security procedures.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct SecurityConfig {
    /// Enable Secure Simple Pairing when the controller supports it.
    pub simple_pairing: bool,
    /// Enable Secure Connections host support when the controller supports it.
    pub secure_connections: bool,
    /// Enable the legacy authentication policy.
    pub authentication: bool,
    /// Local Secure Simple Pairing IO capability.
    pub io_capability: IoCapabilities,
    /// OOB data present flags reported to the peer.
    pub oob_data_present: u8,
    /// Authentication requirements reported to the peer.
    ///
    /// See [`AUTH_REQUIREMENT_BONDING`] and [`AUTH_REQUIREMENT_MITM`].
    pub authentication_requirements: u8,
    /// Reply to `IO Capability Request` automatically from this configuration.
    ///
    /// When disabled, the stack emits [`crate::Event::IoCapabilityRequest`] and
    /// waits for [`crate::Host::reply_io_capability`].
    pub auto_reply_io_capability: bool,
    /// Whether pairing prompts need an application decision.
    ///
    /// With [`PairingAuthorization::AppDecision`] the first prompt of a pairing
    /// attempt is held and reported as [`crate::Event::PairingRequest`], so the
    /// application decides whether to bond without globally suppressing the
    /// prompts that answer the pairing.
    pub pairing_authorization: PairingAuthorization,
    /// Out-of-band pairing data.
    ///
    /// When present, `Remote OOB Data Request` is answered automatically.
    /// Otherwise the request is rejected with the HCI OOB-not-available status.
    pub oob_data: Option<OobData>,
}

impl SecurityConfig {
    /// The default security configuration.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            simple_pairing: true,
            secure_connections: true,
            authentication: false,
            io_capability: IoCapabilities::NoInputNoOutput,
            oob_data_present: 0,
            authentication_requirements: 0,
            auto_reply_io_capability: false,
            pairing_authorization: PairingAuthorization::Always,
            oob_data: None,
        }
    }

    /// Sets the local IO capability.
    #[must_use]
    pub const fn with_io_capability(mut self, io_capability: IoCapabilities) -> Self {
        self.io_capability = io_capability;
        self
    }

    /// Sets the authentication requirements reported to the peer.
    #[must_use]
    pub const fn with_authentication_requirements(mut self, requirements: u8) -> Self {
        self.authentication_requirements = requirements;
        self
    }

    /// Enables or disables automatic IO capability replies.
    #[must_use]
    pub const fn with_auto_reply_io_capability(mut self, enabled: bool) -> Self {
        self.auto_reply_io_capability = enabled;
        self
    }

    /// Sets how pairing prompts are authorized.
    #[must_use]
    pub const fn with_pairing_authorization(mut self, authorization: PairingAuthorization) -> Self {
        self.pairing_authorization = authorization;
        self
    }

    /// Sets the out-of-band pairing data.
    #[must_use]
    pub const fn with_oob_data(mut self, oob_data: OobData) -> Self {
        self.oob_data = Some(oob_data);
        self
    }
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authentication_requirements_match_hci_values() {
        // Core Vol 4 Part E §7.1.29 `Authentication_Requirements`.
        assert_eq!(AUTH_REQUIREMENT_MITM, 0x01);
        assert_eq!(AUTH_REQUIREMENT_DEDICATED_BONDING, 0x02);
        assert_eq!(AUTH_REQUIREMENT_BONDING, 0x04);

        // The HCI parameter is additive for MITM plus one bonding mode.
        assert_eq!(
            AUTH_REQUIREMENT_DEDICATED_BONDING | AUTH_REQUIREMENT_MITM,
            0x03
        );
        assert_eq!(AUTH_REQUIREMENT_BONDING | AUTH_REQUIREMENT_MITM, 0x05);
    }
}
