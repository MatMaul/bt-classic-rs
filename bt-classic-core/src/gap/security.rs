//! Security state and per-service security requirements.
//!
//! The controller performs the cryptographic work. The host records the
//! resulting security properties for each link, drives the HCI pairing
//! procedures on behalf of the application, and exposes the outcomes through
//! [`crate::Event`].
//!
//! Link keys, PINs, and passkeys are application-owned secret material. This
//! module never stores link keys and redacts secret values from `Debug` and
//! `defmt` output.

use crate::hci::EncryptionEnabled;

/// Security properties of an established ACL link.
///
/// All fields are updated from HCI authentication, encryption, and pairing
/// events. The state is a conservative snapshot: a property is only set when
/// the controller has reported it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct SecurityState {
    /// The link has been authenticated.
    pub authenticated: bool,
    /// Link encryption is enabled.
    pub encrypted: bool,
    /// The reported encryption mode, including reserved values.
    pub encryption: EncryptionEnabled,
    /// Authentication was protected against a man-in-the-middle.
    pub mitm_protected: bool,
    /// Negotiated encryption key size in octets, or zero when unknown.
    pub key_size: u8,
    /// A link key has been generated and reported by the controller.
    pub bonded: bool,
}

impl SecurityState {
    /// A state with no security properties.
    pub const NONE: Self = Self {
        authenticated: false,
        encrypted: false,
        encryption: EncryptionEnabled::Off,
        mitm_protected: false,
        key_size: 0,
        bonded: false,
    };

    /// Creates an empty state.
    #[must_use]
    pub const fn new() -> Self {
        Self::NONE
    }

    /// Returns whether this state satisfies `requirements`.
    ///
    /// `authorization` is an application policy and is not decided by the
    /// stack; callers enforce it separately.
    #[must_use]
    pub const fn satisfies(self, requirements: SecurityRequirements) -> bool {
        (!requirements.authentication || self.authenticated)
            && (!requirements.encryption || self.encrypted)
            && (!requirements.mitm_protection || self.mitm_protected)
    }
}

/// Security properties required before an L2CAP service may be used.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct SecurityRequirements {
    /// Require an authenticated link.
    pub authentication: bool,
    /// Require link encryption.
    pub encryption: bool,
    /// Require man-in-the-middle protection.
    pub mitm_protection: bool,
    /// Require explicit application authorization.
    ///
    /// The stack cannot evaluate this itself. Automatic acceptance is blocked
    /// when it is set; a manual policy lets [`crate::Host::l2cap_accept`]
    /// serve as the authorization step.
    pub authorization: bool,
}

impl SecurityRequirements {
    /// No security requirements.
    pub const NONE: Self = Self {
        authentication: false,
        encryption: false,
        mitm_protection: false,
        authorization: false,
    };

    /// Creates an empty requirement set.
    #[must_use]
    pub const fn new() -> Self {
        Self::NONE
    }

    /// Requires an authenticated link.
    #[must_use]
    pub const fn authenticated() -> Self {
        Self {
            authentication: true,
            ..Self::NONE
        }
    }

    /// Requires an encrypted link.
    #[must_use]
    pub const fn encrypted() -> Self {
        Self {
            encryption: true,
            ..Self::NONE
        }
    }

    /// Requires authentication, encryption, and MITM protection.
    #[must_use]
    pub const fn high() -> Self {
        Self {
            authentication: true,
            encryption: true,
            mitm_protection: true,
            authorization: false,
        }
    }

    /// Returns whether `state` satisfies these requirements.
    #[must_use]
    pub const fn is_satisfied_by(self, state: SecurityState) -> bool {
        state.satisfies(self)
    }
}

/// Out-of-band pairing data supplied by the application.
///
/// The C and R values are secret material and are redacted from logging.
#[derive(Clone, Copy, PartialEq, Eq, Hash, derive_more::Debug)]
#[debug("OobData(***)")]
pub struct OobData {
    c: [u8; 16],
    r: [u8; 16],
}

impl OobData {
    /// Creates OOB data from the 16-octet C and R values.
    #[must_use]
    pub const fn new(c: [u8; 16], r: [u8; 16]) -> Self {
        Self { c, r }
    }

    /// Returns the C value.
    #[must_use]
    pub const fn c(&self) -> &[u8; 16] {
        &self.c
    }

    /// Returns the R value.
    #[must_use]
    pub const fn r(&self) -> &[u8; 16] {
        &self.r
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for OobData {
    fn format(&self, f: defmt::Formatter<'_>) {
        defmt::write!(f, "OobData(***)");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn requirements_check_recorded_state() {
        let mut state = SecurityState::new();
        let requirements = SecurityRequirements {
            authentication: true,
            encryption: true,
            mitm_protection: true,
            authorization: false,
        };

        assert!(!requirements.is_satisfied_by(state));
        state.authenticated = true;
        assert!(!requirements.is_satisfied_by(state));
        state.encrypted = true;
        assert!(!requirements.is_satisfied_by(state));
        state.mitm_protected = true;
        assert!(requirements.is_satisfied_by(state));
        assert!(state.satisfies(requirements));
    }

    #[test]
    fn empty_requirements_match_any_state() {
        assert!(SecurityRequirements::NONE.is_satisfied_by(SecurityState::NONE));
    }

    #[test]
    fn oob_data_is_redacted() {
        let oob = OobData::new([0xaa; 16], [0xbb; 16]);
        assert_eq!(format!("{oob:?}"), "OobData(***)");
        assert_eq!(oob.c(), &[0xaa; 16]);
        assert_eq!(oob.r(), &[0xbb; 16]);
    }
}
