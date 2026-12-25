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
use bt_core::addr::{AuthenticationRequirements, BdAddr, IoCapabilities, LinkKeyType};

/// Minimum encryption key size for Security Mode 4 levels 1-3, in octets.
///
/// Table 5.8 requires at least 56-bit equivalent strength (7 octets).
pub const MIN_ENCRYPTION_KEY_SIZE: u8 = 7;

/// Minimum encryption key size for Security Mode 4 Level 4, in octets.
///
/// Table 5.8 requires 128-bit equivalent strength (16 octets).
pub const STRONG_ENCRYPTION_KEY_SIZE: u8 = 16;

/// Secure Simple Pairing association model implied by both sides' IO
/// capabilities, OOB data, and authentication requirements.
///
/// This models the authenticated/unauthenticated outcome of Vol 3 Part C
/// §5.2.2.6 (Table 5.7) so the host can check the link-key type the controller
/// reports. It deliberately does not model which side displays or enters a
/// passkey: that role selection remains the controller's job, and only the
/// resulting authenticated/unauthenticated property is needed here.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum AssociationModel {
    /// OOB authentication data is present on at least one side.
    OutOfBand,
    /// Both sides requested MITM protection not required, so Just Works is
    /// used (Table 5.7 only applies when one side requires MITM).
    JustWorks,
    /// Numeric Comparison with confirmation on both sides.
    NumericComparison,
    /// Numeric Comparison where at least one side confirms automatically.
    NumericComparisonAutoConfirm,
    /// Passkey Entry.
    PasskeyEntry,
}

impl AssociationModel {
    /// Returns whether the model produces an authenticated (MITM-protected)
    /// link key.
    #[must_use]
    pub const fn is_authenticated(self) -> bool {
        matches!(
            self,
            Self::OutOfBand | Self::NumericComparison | Self::PasskeyEntry
        )
    }

    /// Returns the minimum GAP Security Mode 4 level the resulting link key
    /// must prove.
    #[must_use]
    pub const fn expected_level(self) -> SecurityLevel {
        if self.is_authenticated() {
            SecurityLevel::Level3
        } else {
            // An unauthenticated SSP key still outranks a legacy combination
            // key (Table 5.8), so Level 2 rejects a legacy downgrade.
            SecurityLevel::Level2
        }
    }
}

/// Determines the Secure Simple Pairing association model implied by the two
/// sides' IO capabilities, OOB data, and authentication requirements.
///
/// Returns `None` when the model cannot be determined from the recorded values,
/// for example when MITM protection is required and the peer's IO capability
/// is unknown. When neither side requires MITM protection, §5.2.2.6 fixes the
/// result to Just Works without consulting the IO capabilities.
#[must_use]
pub fn association_model(
    local_io_capability: IoCapabilities,
    local_oob_data: bool,
    local_requirements: AuthenticationRequirements,
    remote_io_capability: Option<IoCapabilities>,
    remote_oob_data: bool,
    remote_requirements: AuthenticationRequirements,
) -> Option<AssociationModel> {
    // Table 5.6: OOB wins as soon as either side has the other's OOB data.
    if local_oob_data || remote_oob_data {
        return Some(AssociationModel::OutOfBand);
    }

    // Table 5.7 step 2: when neither side requires MITM protection the Link
    // Managers use Numeric Comparison with automatic confirmation (Just Works),
    // regardless of the IO capabilities (Vol 3 Part C §5.2.2.6).
    if !local_requirements.require_mitm() && !remote_requirements.require_mitm() {
        return Some(AssociationModel::JustWorks);
    }
    let remote_io_capability = remote_io_capability?;

    use IoCapabilities::{DisplayOnly, DisplayYesNo, KeyboardOnly, NoInputNoOutput};

    // The authenticated/unauthenticated result of Table 5.7 is symmetric in
    // the two roles, so only the capability pair matters here.
    match (local_io_capability, remote_io_capability) {
        (NoInputNoOutput, _) | (_, NoInputNoOutput) => {
            Some(AssociationModel::NumericComparisonAutoConfirm)
        }
        (KeyboardOnly, _) | (_, KeyboardOnly) => Some(AssociationModel::PasskeyEntry),
        (DisplayYesNo, DisplayYesNo) => Some(AssociationModel::NumericComparison),
        (DisplayOnly, DisplayOnly) | (DisplayOnly, DisplayYesNo) | (DisplayYesNo, DisplayOnly) => {
            Some(AssociationModel::NumericComparisonAutoConfirm)
        }
    }
}

/// GAP Security Mode 4 security level.
///
/// The levels and their key requirements are defined in Vol 3 Part C
/// §5.2.2.8 and Table 5.8. Levels are ordered by decreasing permissiveness:
/// `Level0` has no requirements and `Level4` has the strongest.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
#[repr(u8)]
pub enum SecurityLevel {
    /// Level 0: no authentication, MITM protection, encryption, or key
    /// strength required.
    #[default]
    Level0 = 0,
    /// Level 1: authentication and at least 56-bit encryption are required
    /// only when encryption is enabled. No link-key type is required. An
    /// encrypted link whose key size is unknown or below 56 bits does not
    /// satisfy Level 1.
    Level1 = 1,
    /// Level 2: the remote device is authenticated, encryption is enabled
    /// with at least 56-bit strength, and the link key is at least an
    /// unauthenticated Secure Simple Pairing key (the SSP column of
    /// Table 5.8). MITM protection is not required.
    Level2 = 2,
    /// Level 3: authentication, MITM protection, encryption with at least
    /// 56-bit strength, and an authenticated link key are required.
    Level3 = 3,
    /// Level 4: authentication, MITM protection, encryption with AES-CCM and
    /// at least 128-bit strength, and an authenticated P-256 link key are
    /// required. §5.2.2.8 requires FIPS-approved algorithms at Level 4, so the
    /// legacy E0 cipher is not allowed.
    Level4 = 4,
}

impl SecurityLevel {
    /// Decodes a numeric level (0-4).
    #[must_use]
    pub const fn from_u8(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Level0),
            1 => Some(Self::Level1),
            2 => Some(Self::Level2),
            3 => Some(Self::Level3),
            4 => Some(Self::Level4),
            _ => None,
        }
    }

    /// Returns the numeric level (0-4).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Returns whether `key_type` is at least the given Table 5.8 strength rank.
///
/// The ranks follow Vol 3 Part C §5.2.2.8 line 1592: authenticated link keys
/// rank above unauthenticated keys, which rank above legacy combination keys.
/// Unknown or ambiguous key types never prove a strength requirement.
const fn key_rank_at_least(key_type: Option<LinkKeyType>, minimum: u8) -> bool {
    let rank = match key_type {
        Some(LinkKeyType::AuthenticatedCombinationP256) => 4,
        Some(LinkKeyType::AuthenticatedCombination) => 3,
        Some(LinkKeyType::UnauthenticatedCombination)
        | Some(LinkKeyType::UnauthenticatedCombinationP256) => 2,
        Some(LinkKeyType::Combination) | Some(LinkKeyType::DebugCombination) => 1,
        // The strength of a changed combination key depends on the key it
        // replaces, and an unrecognized key type cannot be ranked at all.
        Some(LinkKeyType::ChangedCombination) | Some(LinkKeyType::Unknown(_)) | None => {
            return false;
        }
    };
    rank >= minimum
}

/// Returns whether `key_type` is an authenticated link key (Vol 3 Part C
/// §5.2.2.8), i.e. one created by the Numeric Comparison, Out-of-Band, or
/// Passkey Entry Secure Simple Pairing association models.
#[must_use]
pub const fn link_key_type_is_authenticated(key_type: LinkKeyType) -> bool {
    matches!(
        key_type,
        LinkKeyType::AuthenticatedCombination | LinkKeyType::AuthenticatedCombinationP256
    )
}

/// Returns whether a link key of `key_type` proves the strength required by
/// `level`.
///
/// This evaluates only the Table 5.8 link-key-type constraint. It is used
/// before a link is established (for example when answering a `Link Key
/// Request`), when authentication, encryption, and key size are not known yet;
/// the synthetic state therefore assumes those properties are present so the
/// result depends only on the key type. Levels 0 and 1 do not constrain the key
/// type. For the SSP column (the default when `remote_supports_ssp` is `None`
/// or `Some(true)`), Level 2 requires at least an unauthenticated Secure
/// Simple Pairing key, Level 3 an authenticated key, and Level 4 an
/// authenticated P-256 key. For the non-SSP column, Levels 2 and 3 accept a
/// legacy `Combination` key and Level 4 is not applicable. An unknown or
/// ambiguous key type never proves a requirement.
#[must_use]
pub const fn link_key_meets_level(
    key_type: Option<LinkKeyType>,
    level: SecurityLevel,
    remote_supports_ssp: Option<bool>,
) -> bool {
    SecurityState {
        authenticated: true,
        encryption: EncryptionEnabled::OnAesCcm,
        mitm_protected: (level as u8) >= (SecurityLevel::Level3 as u8),
        key_size: match level {
            SecurityLevel::Level4 => STRONG_ENCRYPTION_KEY_SIZE,
            SecurityLevel::Level0 => 0,
            SecurityLevel::Level1 | SecurityLevel::Level2 | SecurityLevel::Level3 => {
                MIN_ENCRYPTION_KEY_SIZE
            }
        },
        bonded: true,
        key_type,
        remote_supports_ssp,
    }
    .meets_level(level)
}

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
    /// The reported encryption mode, including reserved values.
    ///
    /// `Connection Complete` reports only enabled/disabled, which decodes to
    /// [`EncryptionEnabled::On`]; `Encryption Change` reports the specific
    /// cipher when known.
    pub encryption: EncryptionEnabled,
    /// Authentication was protected against a man-in-the-middle.
    pub mitm_protected: bool,
    /// Negotiated encryption key size in octets, or zero when unknown.
    pub key_size: u8,
    /// A link key has been generated and reported by the controller.
    pub bonded: bool,
    /// Type of the link key reported by the controller, or `None` when it has
    /// not been reported (for example when a stored key is reused).
    ///
    /// The type is used to rank the link against the GAP Security Mode 4
    /// levels. A `Changed Combination` key keeps the previously reported type
    /// because it preserves the strength of the key it replaces.
    pub key_type: Option<LinkKeyType>,
    /// Whether the remote device supports Secure Simple Pairing, from its LMP
    /// feature bits (Vol 2 Part C §3.3 feature page 1 bit 0, Vol 3 Part C
    /// §5.2.2.8), or `None` when it has not been determined.
    ///
    /// Table 5.8 has separate link-key columns for remotes that support SSP
    /// and for remotes that do not. `None` is treated as supporting SSP so the
    /// stricter column applies until the peer's capability is known.
    pub remote_supports_ssp: Option<bool>,
}

impl SecurityState {
    /// A state with no security properties.
    pub const NONE: Self = Self {
        authenticated: false,
        encryption: EncryptionEnabled::Off,
        mitm_protected: false,
        key_size: 0,
        bonded: false,
        key_type: None,
        remote_supports_ssp: None,
    };

    /// Creates an empty state.
    #[must_use]
    pub const fn new() -> Self {
        Self::NONE
    }

    /// Returns whether link encryption is enabled.
    ///
    /// This is true for the legacy E0 cipher, AES-CCM, and the
    /// cipher-unspecified enabled value from `Connection Complete`. Level 4
    /// requires AES-CCM specifically; see [`Self::encrypted_with_aes_ccm`].
    #[must_use]
    pub const fn encrypted(self) -> bool {
        self.encryption.is_enabled()
    }

    /// Returns whether link encryption is enabled with AES-CCM.
    ///
    /// Level 4 requires FIPS-approved algorithms and forbids the legacy E0
    /// cipher (Vol 3 Part C §5.2.2.8), so only AES-CCM proves it.
    #[must_use]
    pub const fn encrypted_with_aes_ccm(self) -> bool {
        matches!(self.encryption, EncryptionEnabled::OnAesCcm)
    }

    /// Returns whether this state satisfies `requirements`.
    ///
    /// `authorization` is an application policy and is not decided by the
    /// stack; callers enforce it separately.
    ///
    /// When encryption is required, the reported encryption key size must be
    /// at least [`MIN_ENCRYPTION_KEY_SIZE`]. §5.2.2.8 mandates 56-bit strength
    /// for every service that requires encryption, independent of how the
    /// requirement was expressed, so this applies to the boolean-only helpers
    /// ([`SecurityRequirements::encrypted`], [`SecurityRequirements::high`])
    /// as well as to explicit levels. An unknown key size never satisfies it.
    #[must_use]
    pub const fn satisfies(self, requirements: SecurityRequirements) -> bool {
        (!requirements.authentication || self.authenticated)
            && (!requirements.encryption
                || (self.encrypted() && self.key_size >= MIN_ENCRYPTION_KEY_SIZE))
            && (!requirements.mitm_protection || self.mitm_protected)
            && self.meets_level(requirements.level)
    }

    /// Returns whether this state satisfies a GAP Security Mode 4 level.
    ///
    /// Level 1 deliberately allows an unencrypted link without authentication
    /// because §5.2.2.8 only mandates both when encryption is enabled. Once
    /// encrypted it requires authentication and a 56-bit key size, but it does
    /// not constrain the link-key type (a legacy `Combination` key is
    /// accepted). Levels 2-4 require encryption and consult the reported key
    /// size and link-key type; Level 4 additionally requires AES-CCM because
    /// §5.2.2.8 forbids E0 at that level. A zero (unknown) or short key size
    /// never satisfies an encrypted level, and an unreported/ambiguous key
    /// type never satisfies a level that needs it.
    #[must_use]
    pub const fn meets_level(self, level: SecurityLevel) -> bool {
        let ssp = match self.remote_supports_ssp {
            Some(supported) => supported,
            None => true,
        };
        match level {
            SecurityLevel::Level0 => true,
            SecurityLevel::Level1 => {
                !self.encrypted()
                    || (self.authenticated && self.key_size >= MIN_ENCRYPTION_KEY_SIZE)
            }
            SecurityLevel::Level2 => {
                self.authenticated
                    && self.encrypted()
                    && self.key_size >= MIN_ENCRYPTION_KEY_SIZE
                    && key_rank_at_least(self.key_type, if ssp { 2 } else { 1 })
            }
            SecurityLevel::Level3 => {
                self.authenticated
                    && self.encrypted()
                    && self.key_size >= MIN_ENCRYPTION_KEY_SIZE
                    && (if ssp {
                        self.mitm_protected && key_rank_at_least(self.key_type, 3)
                    } else {
                        // Table 5.8's non-SSP column accepts a legacy
                        // Combination key for Level 3.
                        key_rank_at_least(self.key_type, 1)
                    })
            }
            SecurityLevel::Level4 => {
                // Table 5.8's non-SSP column is NA for Level 4, and §5.2.2.8
                // requires FIPS-approved algorithms at Level 4 (E0 not
                // allowed).
                ssp && self.authenticated
                    && self.mitm_protected
                    && self.encrypted_with_aes_ccm()
                    && self.key_size >= STRONG_ENCRYPTION_KEY_SIZE
                    && key_rank_at_least(self.key_type, 4)
            }
        }
    }

    /// Returns the highest GAP Security Mode 4 level the link can prove.
    ///
    /// An unauthenticated link reports `Level0`, and an authenticated but
    /// unencrypted link reports `Level1` (Level 1 does not mandate encryption).
    /// Once encryption is enabled, however, §5.2.2.8 mandates a key of at least
    /// 56-bit equivalent strength, so an encrypted link whose key size is
    /// unknown (zero) or below 56 bits reports `Level0`: it proves no GAP
    /// level. Level 4 additionally requires AES-CCM because §5.2.2.8 forbids
    /// E0 at that level. This is a strength report, not a policy decision: use
    /// [`Self::satisfies`] to test specific requirements.
    #[must_use]
    pub const fn level(self) -> SecurityLevel {
        if !self.authenticated {
            return SecurityLevel::Level0;
        }
        if !self.encrypted() {
            return SecurityLevel::Level1;
        }
        // With encryption enabled, Level 1 itself requires a 56-bit key; an
        // unknown or shorter key proves no level at all.
        if self.key_size < MIN_ENCRYPTION_KEY_SIZE {
            return SecurityLevel::Level0;
        }
        let ssp = match self.remote_supports_ssp {
            Some(supported) => supported,
            None => true,
        };
        if !ssp {
            // Table 5.8's non-SSP column caps the link at Level 3 and accepts
            // a legacy Combination key for Levels 2 and 3.
            if key_rank_at_least(self.key_type, 1) {
                SecurityLevel::Level3
            } else {
                SecurityLevel::Level1
            }
        } else if self.mitm_protected
            && self.encrypted_with_aes_ccm()
            && self.key_size >= STRONG_ENCRYPTION_KEY_SIZE
            && key_rank_at_least(self.key_type, 4)
        {
            SecurityLevel::Level4
        } else if self.mitm_protected && key_rank_at_least(self.key_type, 3) {
            SecurityLevel::Level3
        } else if key_rank_at_least(self.key_type, 2) {
            SecurityLevel::Level2
        } else {
            SecurityLevel::Level1
        }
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
    /// The stack cannot evaluate this itself. When it is set, an otherwise
    /// automatic PSM policy holds an inbound request with a Pending Connection
    /// Response and reports it through `Event::L2capChannelRequest`, so
    /// [`crate::Host::l2cap_accept`] serves as the authorization step (and
    /// [`crate::Host::l2cap_reject`] denies it).
    pub authorization: bool,
    /// Minimum GAP Security Mode 4 level, or [`SecurityLevel::Level0`] for no
    /// level requirement.
    ///
    /// This is evaluated in addition to the boolean fields above. The
    /// booleans are kept for compatibility and allow requirements that do not
    /// map cleanly onto a GAP level; `level` adds the link-key-type and
    /// encryption-key-size constraints of Table 5.8. See [`SecurityLevel`] for
    /// the exact mapping.
    pub level: SecurityLevel,
}

impl SecurityRequirements {
    /// No security requirements.
    pub const NONE: Self = Self {
        authentication: false,
        encryption: false,
        mitm_protection: false,
        authorization: false,
        level: SecurityLevel::Level0,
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
    ///
    /// As required by §5.2.2.8, this also enforces the 56-bit minimum
    /// encryption key size; an encrypted link whose key size was not reported
    /// does not satisfy it.
    #[must_use]
    pub const fn encrypted() -> Self {
        Self {
            encryption: true,
            ..Self::NONE
        }
    }

    /// Requires authentication, encryption, and MITM protection.
    ///
    /// This is the boolean requirement set. It enforces the 56-bit minimum
    /// encryption key size mandated by §5.2.2.8, but it does not impose a link
    /// key type; use [`Self::at_level`] with [`SecurityLevel::Level3`] or
    /// [`SecurityLevel::Level4`] when the full Table 5.8 strength must be
    /// enforced.
    #[must_use]
    pub const fn high() -> Self {
        Self {
            authentication: true,
            encryption: true,
            mitm_protection: true,
            authorization: false,
            level: SecurityLevel::Level0,
        }
    }

    /// Requires a minimum GAP Security Mode 4 level.
    ///
    /// The returned set has no boolean requirements; the level itself implies
    /// the authentication, encryption, MITM, link-key-type, and key-size
    /// constraints listed on [`SecurityLevel`].
    #[must_use]
    pub const fn at_level(level: SecurityLevel) -> Self {
        Self {
            level,
            ..Self::NONE
        }
    }

    /// Sets the minimum GAP Security Mode 4 level.
    #[must_use]
    pub const fn with_level(mut self, level: SecurityLevel) -> Self {
        self.level = level;
        self
    }

    /// Returns whether authentication is needed to satisfy these requirements.
    ///
    /// Levels 2-4 require authentication; Level 1 requires it only when
    /// encryption is enabled, which is expressed by the `encryption` boolean.
    #[must_use]
    pub const fn requires_authentication(self) -> bool {
        self.authentication
            || (self.level as u8) >= (SecurityLevel::Level2 as u8)
            // Level 1 requires authentication when encryption is requested.
            || ((self.level as u8) == (SecurityLevel::Level1 as u8) && self.encryption)
    }

    /// Returns whether encryption is needed to satisfy these requirements.
    #[must_use]
    pub const fn requires_encryption(self) -> bool {
        self.encryption || (self.level as u8) >= (SecurityLevel::Level2 as u8)
    }

    /// Returns whether MITM protection is needed to satisfy these requirements.
    #[must_use]
    pub const fn requires_mitm_protection(self) -> bool {
        self.mitm_protection || (self.level as u8) >= (SecurityLevel::Level3 as u8)
    }

    /// Returns whether `state` satisfies these requirements.
    #[must_use]
    pub const fn is_satisfied_by(self, state: SecurityState) -> bool {
        state.satisfies(self)
    }
}

/// Maximum number of peers whose out-of-band data can be configured.
///
/// The table is inline so the bounded build never allocates. Raise this
/// constant to support more peers; each entry holds up to four 16-octet C/R
/// values.
pub const MAX_OOB_DATA: usize = 8;

/// Out-of-band pairing data supplied by the application.
///
/// The C and R values are secret material and are redacted from logging. The
/// same C/R pair shape is used for both the P-192 (Secure Simple Pairing) and
/// P-256 (Secure Connections) values.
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

/// Out-of-band data configured for one remote peer.
///
/// A peer can carry P-192 values, P-256 values, or both. The C/R pairs are
/// secret material and stay redacted from `Debug` and `defmt` output.
#[derive(Clone, Copy, PartialEq, Eq, Hash, derive_more::Debug)]
#[debug("PeerOobData({:?}, ***)", self.addr)]
pub struct PeerOobData {
    addr: BdAddr,
    p192: Option<OobData>,
    p256: Option<OobData>,
}

impl PeerOobData {
    /// Creates a peer entry with P-192 out-of-band data.
    #[must_use]
    pub const fn new(addr: BdAddr, p192: OobData) -> Self {
        Self {
            addr,
            p192: Some(p192),
            p256: None,
        }
    }

    /// Creates a peer entry with P-256 out-of-band data only.
    #[must_use]
    pub const fn p256_only(addr: BdAddr, p256: OobData) -> Self {
        Self {
            addr,
            p192: None,
            p256: Some(p256),
        }
    }

    /// Adds the P-256 values to this entry.
    #[must_use]
    pub const fn with_p256(mut self, p256: OobData) -> Self {
        self.p256 = Some(p256);
        self
    }

    /// Returns the peer address.
    #[must_use]
    pub const fn addr(&self) -> BdAddr {
        self.addr
    }

    /// Returns the P-192 values, if configured.
    #[must_use]
    pub const fn p192(&self) -> Option<OobData> {
        self.p192
    }

    /// Returns the P-256 values, if configured.
    #[must_use]
    pub const fn p256(&self) -> Option<OobData> {
        self.p256
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for PeerOobData {
    fn format(&self, f: defmt::Formatter<'_>) {
        defmt::write!(f, "PeerOobData({:?}, ***)", self.addr.octets());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    #[test]
    fn association_model_follows_table_5_7() {
        use IoCapabilities::{DisplayOnly, DisplayYesNo, KeyboardOnly, NoInputNoOutput};

        // OOB data on either side selects the OOB model regardless of IO caps.
        assert_eq!(
            association_model(
                DisplayOnly,
                true,
                AuthenticationRequirements::NONE,
                Some(NoInputNoOutput),
                false,
                AuthenticationRequirements::NONE
            ),
            Some(AssociationModel::OutOfBand)
        );
        assert_eq!(
            association_model(
                NoInputNoOutput,
                false,
                AuthenticationRequirements::NONE,
                None,
                true,
                AuthenticationRequirements::NONE
            ),
            Some(AssociationModel::OutOfBand)
        );

        // Neither side requires MITM protection: Just Works.
        assert_eq!(
            association_model(
                KeyboardOnly,
                false,
                AuthenticationRequirements::NONE,
                Some(DisplayOnly),
                false,
                AuthenticationRequirements::GENERAL_BONDING
            ),
            Some(AssociationModel::JustWorks)
        );
        // The spec fixes that outcome regardless of the IO capabilities, so a
        // missing peer IO capability does not make it indeterminate.
        assert_eq!(
            association_model(
                KeyboardOnly,
                false,
                AuthenticationRequirements::NONE,
                None,
                false,
                AuthenticationRequirements::GENERAL_BONDING
            ),
            Some(AssociationModel::JustWorks)
        );

        // One side requires MITM protection: Table 5.7 decides.
        for (local, remote, expected) in [
            (
                DisplayOnly,
                DisplayOnly,
                AssociationModel::NumericComparisonAutoConfirm,
            ),
            (
                DisplayOnly,
                DisplayYesNo,
                AssociationModel::NumericComparisonAutoConfirm,
            ),
            (
                DisplayYesNo,
                DisplayYesNo,
                AssociationModel::NumericComparison,
            ),
            (KeyboardOnly, DisplayOnly, AssociationModel::PasskeyEntry),
            (KeyboardOnly, DisplayYesNo, AssociationModel::PasskeyEntry),
            (KeyboardOnly, KeyboardOnly, AssociationModel::PasskeyEntry),
            (DisplayOnly, KeyboardOnly, AssociationModel::PasskeyEntry),
            (
                NoInputNoOutput,
                KeyboardOnly,
                AssociationModel::NumericComparisonAutoConfirm,
            ),
            (
                NoInputNoOutput,
                DisplayYesNo,
                AssociationModel::NumericComparisonAutoConfirm,
            ),
            (
                NoInputNoOutput,
                NoInputNoOutput,
                AssociationModel::NumericComparisonAutoConfirm,
            ),
        ] {
            assert_eq!(
                association_model(
                    local,
                    false,
                    AuthenticationRequirements::from_hci(0x01),
                    Some(remote),
                    false,
                    AuthenticationRequirements::NONE
                ),
                Some(expected),
                "local {local:?}, remote {remote:?}"
            );
        }

        // An unknown remote IO capability prevents mapping when MITM
        // protection is required.
        assert_eq!(
            association_model(
                DisplayOnly,
                false,
                AuthenticationRequirements::from_hci(0x01),
                None,
                false,
                AuthenticationRequirements::NONE
            ),
            None
        );
    }

    #[test]
    fn association_model_expected_levels_require_the_matching_key_strength() {
        assert_eq!(
            AssociationModel::OutOfBand.expected_level(),
            SecurityLevel::Level3
        );
        assert_eq!(
            AssociationModel::PasskeyEntry.expected_level(),
            SecurityLevel::Level3
        );
        assert_eq!(
            AssociationModel::NumericComparison.expected_level(),
            SecurityLevel::Level3
        );
        assert!(!AssociationModel::NumericComparisonAutoConfirm.is_authenticated());
        assert_eq!(
            AssociationModel::NumericComparisonAutoConfirm.expected_level(),
            SecurityLevel::Level2
        );
        // Just Works expects an unauthenticated SSP key, which still outranks a
        // legacy combination key.
        assert_eq!(
            AssociationModel::JustWorks.expected_level(),
            SecurityLevel::Level2
        );
        assert!(!link_key_meets_level(
            Some(LinkKeyType::Combination),
            AssociationModel::JustWorks.expected_level(),
            None
        ));
        assert!(link_key_meets_level(
            Some(LinkKeyType::UnauthenticatedCombination),
            AssociationModel::JustWorks.expected_level(),
            None
        ));
    }

    #[test]
    fn link_key_type_ranks_follow_table_5_8() {
        // Level 3 requires an authenticated key in the SSP column.
        assert!(link_key_meets_level(
            Some(LinkKeyType::AuthenticatedCombination),
            SecurityLevel::Level3,
            Some(true)
        ));
        assert!(link_key_meets_level(
            Some(LinkKeyType::AuthenticatedCombinationP256),
            SecurityLevel::Level3,
            Some(true)
        ));
        assert!(!link_key_meets_level(
            Some(LinkKeyType::UnauthenticatedCombination),
            SecurityLevel::Level3,
            Some(true)
        ));

        // Level 2 accepts an unauthenticated SSP key but not a legacy key.
        assert!(link_key_meets_level(
            Some(LinkKeyType::UnauthenticatedCombination),
            SecurityLevel::Level2,
            Some(true)
        ));
        assert!(!link_key_meets_level(
            Some(LinkKeyType::Combination),
            SecurityLevel::Level2,
            Some(true)
        ));

        // Level 4 requires an authenticated P-256 key.
        assert!(!link_key_meets_level(
            Some(LinkKeyType::AuthenticatedCombination),
            SecurityLevel::Level4,
            Some(true)
        ));
        assert!(link_key_meets_level(
            Some(LinkKeyType::AuthenticatedCombinationP256),
            SecurityLevel::Level4,
            Some(true)
        ));

        // Unknown or ambiguous types never prove a requirement, but Levels 0
        // and 1 do not constrain the key type.
        assert!(!link_key_meets_level(None, SecurityLevel::Level2, None));
        assert!(!link_key_meets_level(
            Some(LinkKeyType::ChangedCombination),
            SecurityLevel::Level2,
            None
        ));
        assert!(link_key_meets_level(None, SecurityLevel::Level0, None));
        assert!(link_key_meets_level(None, SecurityLevel::Level1, None));
    }

    #[test]
    fn non_ssp_column_accepts_combination_keys_up_to_level_three() {
        // Table 5.8's non-SSP column requires a Combination key for Levels 2
        // and 3, and Level 4 is not applicable.
        for level in [SecurityLevel::Level2, SecurityLevel::Level3] {
            assert!(link_key_meets_level(
                Some(LinkKeyType::Combination),
                level,
                Some(false)
            ));
            assert!(link_key_meets_level(
                Some(LinkKeyType::AuthenticatedCombination),
                level,
                Some(false)
            ));
        }
        assert!(!link_key_meets_level(
            Some(LinkKeyType::Combination),
            SecurityLevel::Level4,
            Some(false)
        ));
        assert!(!link_key_meets_level(
            Some(LinkKeyType::AuthenticatedCombinationP256),
            SecurityLevel::Level4,
            Some(false)
        ));
        assert!(!link_key_meets_level(
            None,
            SecurityLevel::Level2,
            Some(false)
        ));
        assert!(!link_key_meets_level(
            Some(LinkKeyType::ChangedCombination),
            SecurityLevel::Level2,
            Some(false)
        ));
    }

    #[test]
    fn requirements_check_recorded_state() {
        let mut state = SecurityState::new();
        let requirements = SecurityRequirements {
            authentication: true,
            encryption: true,
            mitm_protection: true,
            authorization: false,
            level: SecurityLevel::Level0,
        };

        assert!(!requirements.is_satisfied_by(state));
        state.authenticated = true;
        assert!(!requirements.is_satisfied_by(state));
        state.encryption = EncryptionEnabled::OnAesCcm;
        assert!(!requirements.is_satisfied_by(state));
        state.mitm_protected = true;
        // Encryption alone is not enough: the 56-bit minimum applies even
        // though the requirement left `level` at Level0.
        assert!(!requirements.is_satisfied_by(state));
        state.key_size = MIN_ENCRYPTION_KEY_SIZE;
        assert!(requirements.is_satisfied_by(state));
        assert!(state.satisfies(requirements));
    }

    #[test]
    fn boolean_requirements_enforce_the_minimum_key_size() {
        for requirements in [
            SecurityRequirements::encrypted(),
            SecurityRequirements::high(),
        ] {
            // An unknown key size never satisfies a requirement that mandates
            // encryption.
            assert!(!requirements.is_satisfied_by(state(
                true,
                true,
                true,
                0,
                Some(LinkKeyType::AuthenticatedCombination)
            )));
            // Nor does a key below the 56-bit minimum.
            assert!(!requirements.is_satisfied_by(state(
                true,
                true,
                true,
                MIN_ENCRYPTION_KEY_SIZE - 1,
                Some(LinkKeyType::AuthenticatedCombination)
            )));
            assert!(requirements.is_satisfied_by(state(
                true,
                true,
                true,
                MIN_ENCRYPTION_KEY_SIZE,
                Some(LinkKeyType::AuthenticatedCombination)
            )));
        }

        // `encrypted()` deliberately allows an unauthenticated link.
        assert!(SecurityRequirements::encrypted().is_satisfied_by(state(
            false,
            true,
            false,
            MIN_ENCRYPTION_KEY_SIZE,
            None
        )));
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

    #[test]
    fn peer_oob_data_is_redacted() {
        let entry = PeerOobData::new(
            BdAddr::new([1, 2, 3, 4, 5, 6]),
            OobData::new([0xaa; 16], [0xbb; 16]),
        )
        .with_p256(OobData::new([0xcc; 16], [0xdd; 16]));
        let text = format!("{entry:?}");
        assert!(!text.contains("aa"), "{text}");
        assert!(!text.contains("cc"), "{text}");
        assert!(text.contains("***"), "{text}");
        assert_eq!(entry.p192().unwrap().c(), &[0xaa; 16]);
        assert_eq!(entry.p256().unwrap().c(), &[0xcc; 16]);
    }

    fn state(
        authenticated: bool,
        encrypted: bool,
        mitm_protected: bool,
        key_size: u8,
        key_type: Option<LinkKeyType>,
    ) -> SecurityState {
        SecurityState {
            authenticated,
            encryption: if encrypted {
                EncryptionEnabled::OnAesCcm
            } else {
                EncryptionEnabled::Off
            },
            mitm_protected,
            key_size,
            key_type,
            ..SecurityState::NONE
        }
    }

    const STRONG: SecurityState = SecurityState {
        authenticated: true,
        encryption: EncryptionEnabled::OnAesCcm,
        mitm_protected: true,
        key_size: STRONG_ENCRYPTION_KEY_SIZE,
        bonded: true,
        key_type: Some(LinkKeyType::AuthenticatedCombinationP256),
        remote_supports_ssp: None,
    };

    #[test]
    fn level_zero_needs_nothing() {
        assert!(SecurityState::NONE.meets_level(SecurityLevel::Level0));
        assert!(
            SecurityRequirements::at_level(SecurityLevel::Level0)
                .is_satisfied_by(SecurityState::NONE)
        );
    }

    #[test]
    fn level_one_requires_security_only_when_encrypted() {
        let requirement = SecurityRequirements::at_level(SecurityLevel::Level1);
        assert!(requirement.is_satisfied_by(SecurityState::NONE));
        assert!(requirement.is_satisfied_by(state(
            true,
            false,
            false,
            0,
            Some(LinkKeyType::Combination)
        )));

        // Once encryption is enabled, authentication and 56 bits are required.
        assert!(!requirement.is_satisfied_by(state(
            false,
            true,
            false,
            MIN_ENCRYPTION_KEY_SIZE,
            None
        )));
        assert!(!requirement.is_satisfied_by(state(
            true,
            true,
            false,
            MIN_ENCRYPTION_KEY_SIZE - 1,
            Some(LinkKeyType::UnauthenticatedCombination)
        )));
        assert!(!requirement.is_satisfied_by(state(
            true,
            true,
            false,
            0,
            Some(LinkKeyType::UnauthenticatedCombination)
        )));
        assert!(requirement.is_satisfied_by(state(
            true,
            true,
            false,
            MIN_ENCRYPTION_KEY_SIZE,
            Some(LinkKeyType::UnauthenticatedCombination)
        )));
        // Level 1 does not constrain the link-key type: a legacy Combination
        // key still satisfies an encrypted Level-1 link.
        assert!(requirement.is_satisfied_by(state(
            true,
            true,
            false,
            MIN_ENCRYPTION_KEY_SIZE,
            Some(LinkKeyType::Combination)
        )));
        assert!(link_key_meets_level(
            Some(LinkKeyType::Combination),
            SecurityLevel::Level1,
            None
        ));
        // An encrypted link with an unknown (zero) key size cannot prove the
        // mandatory 56-bit minimum, so it does not satisfy Level 1 either.
        assert!(!requirement.is_satisfied_by(state(
            true,
            true,
            false,
            0,
            Some(LinkKeyType::UnauthenticatedCombination)
        )));
    }

    #[test]
    fn level_two_ranks_legacy_below_unauthenticated() {
        let requirement = SecurityRequirements::at_level(SecurityLevel::Level2);
        assert!(requirement.is_satisfied_by(state(
            true,
            true,
            false,
            MIN_ENCRYPTION_KEY_SIZE,
            Some(LinkKeyType::UnauthenticatedCombination)
        )));
        assert!(requirement.is_satisfied_by(state(
            true,
            true,
            false,
            MIN_ENCRYPTION_KEY_SIZE,
            Some(LinkKeyType::UnauthenticatedCombinationP256)
        )));

        // A legacy combination key ranks below an unauthenticated SSP key.
        assert!(!requirement.is_satisfied_by(state(
            true,
            true,
            false,
            MIN_ENCRYPTION_KEY_SIZE,
            Some(LinkKeyType::Combination)
        )));
        // An authenticated key is stronger than the Level 2 minimum.
        assert!(requirement.is_satisfied_by(state(
            true,
            true,
            false,
            MIN_ENCRYPTION_KEY_SIZE,
            Some(LinkKeyType::AuthenticatedCombination)
        )));
        assert!(!requirement.is_satisfied_by(state(
            true,
            true,
            false,
            MIN_ENCRYPTION_KEY_SIZE,
            Some(LinkKeyType::ChangedCombination)
        )));

        // A key that was never reported cannot prove Level 2.
        assert!(!requirement.is_satisfied_by(state(
            true,
            true,
            false,
            MIN_ENCRYPTION_KEY_SIZE,
            None
        )));
        // 56 bits is a hard minimum, and an unknown size is not proof.
        assert!(!requirement.is_satisfied_by(state(
            true,
            true,
            false,
            MIN_ENCRYPTION_KEY_SIZE - 1,
            Some(LinkKeyType::UnauthenticatedCombination)
        )));
        assert!(!requirement.is_satisfied_by(state(
            true,
            true,
            false,
            0,
            Some(LinkKeyType::UnauthenticatedCombination)
        )));
        // Encryption is required.
        assert!(!requirement.is_satisfied_by(state(
            true,
            false,
            false,
            MIN_ENCRYPTION_KEY_SIZE,
            Some(LinkKeyType::UnauthenticatedCombination)
        )));
    }

    #[test]
    fn level_three_requires_an_authenticated_key() {
        let requirement = SecurityRequirements::at_level(SecurityLevel::Level3);
        assert!(requirement.is_satisfied_by(state(
            true,
            true,
            true,
            MIN_ENCRYPTION_KEY_SIZE,
            Some(LinkKeyType::AuthenticatedCombination)
        )));
        assert!(requirement.is_satisfied_by(state(
            true,
            true,
            true,
            MIN_ENCRYPTION_KEY_SIZE,
            Some(LinkKeyType::AuthenticatedCombinationP256)
        )));
        assert!(!requirement.is_satisfied_by(state(
            true,
            true,
            true,
            MIN_ENCRYPTION_KEY_SIZE,
            Some(LinkKeyType::UnauthenticatedCombination)
        )));
        assert!(!requirement.is_satisfied_by(state(
            true,
            true,
            true,
            MIN_ENCRYPTION_KEY_SIZE - 1,
            Some(LinkKeyType::AuthenticatedCombination)
        )));
        // MITM protection is required.
        assert!(!requirement.is_satisfied_by(state(
            true,
            true,
            false,
            MIN_ENCRYPTION_KEY_SIZE,
            Some(LinkKeyType::AuthenticatedCombination)
        )));
    }

    #[test]
    fn level_four_requires_p256_and_128_bits() {
        let requirement = SecurityRequirements::at_level(SecurityLevel::Level4);
        assert!(requirement.is_satisfied_by(STRONG));
        // 56-bit encryption is not enough even with a P-256 key.
        assert!(!requirement.is_satisfied_by(state(
            true,
            true,
            true,
            MIN_ENCRYPTION_KEY_SIZE,
            Some(LinkKeyType::AuthenticatedCombinationP256)
        )));
        // A 128-bit key from non-P256 authenticated pairing is not enough.
        assert!(!requirement.is_satisfied_by(state(
            true,
            true,
            true,
            STRONG_ENCRYPTION_KEY_SIZE,
            Some(LinkKeyType::AuthenticatedCombination)
        )));
        // An unauthenticated P-256 key is not an authenticated key.
        assert!(!requirement.is_satisfied_by(state(
            true,
            true,
            true,
            STRONG_ENCRYPTION_KEY_SIZE,
            Some(LinkKeyType::UnauthenticatedCombinationP256)
        )));
        // §5.2.2.8 requires FIPS-approved algorithms at Level 4: legacy E0
        // encryption is not allowed even with a P-256 key and 128-bit size.
        let e0_strong = SecurityState {
            encryption: EncryptionEnabled::OnE0,
            ..STRONG
        };
        assert!(!requirement.is_satisfied_by(e0_strong));
        assert!(!e0_strong.meets_level(SecurityLevel::Level4));
        // E0 remains acceptable for Levels 2 and 3.
        assert!(e0_strong.meets_level(SecurityLevel::Level3));
    }

    #[test]
    fn level_reports_the_strongest_proven_level() {
        assert_eq!(SecurityState::NONE.level(), SecurityLevel::Level0);
        assert_eq!(
            state(true, false, false, 0, Some(LinkKeyType::Combination)).level(),
            SecurityLevel::Level1
        );
        assert_eq!(
            state(
                true,
                true,
                false,
                MIN_ENCRYPTION_KEY_SIZE,
                Some(LinkKeyType::UnauthenticatedCombination)
            )
            .level(),
            SecurityLevel::Level2
        );
        assert_eq!(
            state(
                true,
                true,
                true,
                MIN_ENCRYPTION_KEY_SIZE,
                Some(LinkKeyType::AuthenticatedCombination)
            )
            .level(),
            SecurityLevel::Level3
        );
        assert_eq!(STRONG.level(), SecurityLevel::Level4);
        // Once encrypted, an unknown or short key proves no level: Level 1
        // itself requires at least 56-bit strength when encryption is on.
        assert_eq!(
            state(true, true, true, 0, None).level(),
            SecurityLevel::Level0
        );
        assert_eq!(
            state(
                true,
                true,
                true,
                MIN_ENCRYPTION_KEY_SIZE - 1,
                Some(LinkKeyType::AuthenticatedCombinationP256)
            )
            .level(),
            SecurityLevel::Level0
        );
        // An authenticated encrypted link with a 56-bit key and an unranked
        // key type still proves Level 1 (Level 1 does not constrain the key
        // type).
        assert_eq!(
            state(true, true, false, MIN_ENCRYPTION_KEY_SIZE, None).level(),
            SecurityLevel::Level1
        );
        // The legacy E0 cipher is allowed below Level 4 but cannot prove it.
        let e0_strong = SecurityState {
            encryption: EncryptionEnabled::OnE0,
            ..STRONG
        };
        assert_eq!(e0_strong.level(), SecurityLevel::Level3);
    }

    #[test]
    fn boolean_requirements_are_anded_with_the_level() {
        let requirements = SecurityRequirements::at_level(SecurityLevel::Level2);
        assert!(requirements.is_satisfied_by(state(
            true,
            true,
            false,
            MIN_ENCRYPTION_KEY_SIZE,
            Some(LinkKeyType::UnauthenticatedCombination)
        )));

        let with_mitm = SecurityRequirements {
            mitm_protection: true,
            ..SecurityRequirements::at_level(SecurityLevel::Level2)
        };
        assert!(!with_mitm.is_satisfied_by(state(
            true,
            true,
            false,
            MIN_ENCRYPTION_KEY_SIZE,
            Some(LinkKeyType::UnauthenticatedCombination)
        )));
    }

    #[test]
    fn requirement_helpers_follow_the_level() {
        assert!(!SecurityRequirements::NONE.requires_authentication());
        assert!(!SecurityRequirements::NONE.requires_encryption());
        assert!(!SecurityRequirements::NONE.requires_mitm_protection());

        let level_one_encrypted = SecurityRequirements {
            encryption: true,
            ..SecurityRequirements::at_level(SecurityLevel::Level1)
        };
        assert!(level_one_encrypted.requires_authentication());

        let level_two = SecurityRequirements::at_level(SecurityLevel::Level2);
        assert!(level_two.requires_authentication());
        assert!(level_two.requires_encryption());
        assert!(!level_two.requires_mitm_protection());

        let level_three = SecurityRequirements::at_level(SecurityLevel::Level3);
        assert!(level_three.requires_mitm_protection());

        let level_four = SecurityRequirements::at_level(SecurityLevel::Level4);
        assert!(level_four.requires_authentication());
        assert!(level_four.requires_encryption());
        assert!(level_four.requires_mitm_protection());
    }

    #[test]
    fn security_level_round_trips_through_u8() {
        for value in 0..=4 {
            assert_eq!(
                SecurityLevel::from_u8(value).map(SecurityLevel::as_u8),
                Some(value)
            );
        }
        assert_eq!(SecurityLevel::from_u8(5), None);
    }
}
