//! GAP local configuration types.
//!
//! Discovery, connection management, and security procedures are implemented
//! in later milestones.

/// Security-related local configuration used by initialization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct SecurityConfig {
    /// Enable Secure Simple Pairing when the controller supports it.
    pub simple_pairing: bool,
    /// Enable Secure Connections host support when the controller supports it.
    pub secure_connections: bool,
    /// Enable the legacy authentication policy.
    pub authentication: bool,
}

impl SecurityConfig {
    /// The default security configuration.
    pub const fn new() -> Self {
        Self {
            simple_pairing: true,
            secure_connections: true,
            authentication: false,
        }
    }
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self::new()
    }
}
