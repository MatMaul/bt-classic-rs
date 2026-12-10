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

/// Returns whether an HCI `Authentication_Requirements` value requests bonding.
///
/// The parameter is not a bit field: `0x02`/`0x03` request dedicated bonding
/// and `0x04`/`0x05` request general bonding (Vol 4 Part E §7.1.29). A device in
/// non-bondable mode must decline those requests (Vol 3 Part C §4.3.1.1).
#[must_use]
pub const fn authentication_requirements_request_bonding(requirements: u8) -> bool {
    matches!(requirements, 0x02..=0x05)
}

/// Returns whether an HCI `Authentication_Requirements` value requires MITM
/// protection.
///
/// MITM protection is bit 0 in the six defined values (Vol 4 Part E §7.1.29).
#[must_use]
pub const fn authentication_requirements_require_mitm(requirements: u8) -> bool {
    requirements & AUTH_REQUIREMENT_MITM != 0
}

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
    /// Whether the local device accepts bonding (Vol 3 Part C §4.3).
    ///
    /// In non-bondable mode the host declines an IO capability request whose
    /// recorded peer `Authentication_Requirements` requests dedicated
    /// (`0x02`/`0x03`) or general (`0x04`/`0x05`) bonding, and masks the bonding
    /// bits out of its own reply so it never requests a bond either. Connections
    /// that do not request bonding remain possible.
    pub bondable: bool,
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
            bondable: true,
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

    /// Sets whether the device is bondable.
    #[must_use]
    pub const fn with_bondable(mut self, bondable: bool) -> Self {
        self.bondable = bondable;
        self
    }

    /// Returns the `OOB_Data_Present` value to report to the peer.
    ///
    /// A structured [`OobData`] value implies P-192 OOB data is present even
    /// when [`Self::oob_data_present`] was left at zero, because the host can
    /// answer a `Remote OOB Data Request` with it.
    #[must_use]
    pub const fn reported_oob_data_present(&self) -> u8 {
        if self.oob_data_present != 0 {
            self.oob_data_present
        } else if self.oob_data.is_some() {
            0x01
        } else {
            0
        }
    }

    /// Returns whether local OOB authentication data is available to report.
    ///
    /// The HCI `OOB_Data_Present` parameter is set when either the structured
    /// [`OobData`] or the raw flag is configured.
    #[must_use]
    pub const fn has_oob_data(&self) -> bool {
        self.reported_oob_data_present() != 0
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

    #[test]
    fn authentication_requirement_helpers_classify_the_hci_values() {
        for requirements in [0x02, 0x03, 0x04, 0x05] {
            assert!(authentication_requirements_request_bonding(requirements));
        }
        for requirements in [0x00, 0x01, 0x06, 0xff] {
            assert!(!authentication_requirements_request_bonding(requirements));
        }

        for requirements in [0x01, 0x03, 0x05] {
            assert!(authentication_requirements_require_mitm(requirements));
        }
        for requirements in [0x00, 0x02, 0x04] {
            assert!(!authentication_requirements_require_mitm(requirements));
        }
    }

    #[test]
    fn bondable_defaults_to_true_and_can_be_disabled() {
        assert!(SecurityConfig::new().bondable);
        assert!(!SecurityConfig::new().with_bondable(false).bondable);
    }

    #[test]
    fn structured_oob_data_counts_as_present() {
        assert!(!SecurityConfig::new().has_oob_data());
        assert!(
            SecurityConfig::new()
                .with_oob_data(OobData::new([0x11; 16], [0x22; 16]))
                .has_oob_data()
        );
        let config = SecurityConfig {
            oob_data_present: 0x01,
            ..SecurityConfig::new()
        };
        assert!(config.has_oob_data());
    }
}
