//! GAP local configuration types.
//!
//! Discovery, connection management, and security procedures are implemented
//! by [`crate::Host`].

use crate::{
    gap::security::MAX_OOB_DATA, gap::security::OobData, gap::security::PeerOobData,
    gap::security::SecurityRequirements,
};
use bt_core::addr::{AuthenticationRequirements, BdAddr, IoCapabilities, OobDataPresent};
use bt_core::error::Error;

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
    /// Enable Secure Connections host support when the controller supports it.
    pub secure_connections: bool,
    /// Enable the legacy authentication policy.
    pub authentication: bool,
    /// Local Secure Simple Pairing IO capability.
    pub io_capability: IoCapabilities,
    /// Global OOB data present flags advertised when no per-peer entry exists.
    ///
    /// [`Self::reported_oob_data_present_for`] applies the Secure Connections
    /// curve filter to this value and suppresses it for peers discarded with
    /// [`Self::remove_oob_data`].
    pub oob_data_present: OobDataPresent,
    /// Authentication requirements reported to the peer.
    pub authentication_requirements: AuthenticationRequirements,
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
    /// Per-peer out-of-band pairing data.
    ///
    /// A `Remote OOB Data Request` matching an entry is answered automatically,
    /// with the values from that entry. When Secure Connections host support was
    /// accepted, the answer is always `Remote OOB Extended Data Request Reply`,
    /// with zeros for any missing P-192 or P-256 pair. Otherwise the legacy
    /// P-192 reply is used.
    ///
    /// When there is no matching entry but [`Self::oob_data_present`] advertises
    /// OOB data, the request is reported as
    /// [`crate::Event::RemoteOobDataRequest`] so the application can supply the
    /// values with [`crate::Host::reply_oob_data`]. A request is rejected with
    /// the HCI OOB-not-available status when the host advertised no OOB data.
    pub oob_data: [Option<PeerOobData>; MAX_OOB_DATA],
    /// Per-peer OOB data discarded by [`Self::remove_oob_data`].
    ///
    /// Advertisement for these peers is forced to "OOB data not present" until
    /// fresh per-peer data is installed with [`Self::set_oob_data`], so a retry
    /// falls back to the in-band association model even when
    /// [`Self::oob_data_present`] advertises a global default.
    oob_data_discarded: [Option<BdAddr>; MAX_OOB_DATA],
    /// Start link security automatically after each ACL connection completes.
    ///
    /// [`SecurityRequirements::NONE`] (the default) leaves security driven by
    /// the application: the host initiates nothing and an application must call
    /// [`crate::Host::authenticate`], [`crate::Host::encrypt`], or use
    /// [`crate::SecurityManager`].
    ///
    /// When non-empty, the host starts the standard HCI procedures the
    /// requirements need on both inbound and outbound links, satisfying Vol 3
    /// Part C §5.1.4's "initiate authentication after link establishment". It
    /// authenticates when [`SecurityRequirements::requires_authentication`] is
    /// true and, once authentication succeeds, enables encryption when
    /// [`SecurityRequirements::requires_encryption`] is true. Authentication
    /// is also recognized from a responder-side `Simple Pairing Complete` or
    /// `Link Key Notification`, since a responder never receives
    /// `Authentication Complete`. A requirement that only needs encryption (for
    /// example [`SecurityRequirements::encrypted`]) requests encryption
    /// directly. The policy never retries and never disconnects: failures
    /// surface through the usual
    /// [`crate::Event::AuthenticationComplete`] and
    /// [`crate::Event::EncryptionChanged`] events for the application to act on,
    /// and the L2CAP PSM policy still blocks profiles from an unsecured link.
    /// `authorization` is an application policy and is not affected. Do not
    /// combine this with [`crate::SecurityManager`], which drives the same
    /// procedures itself.
    pub auto_security: SecurityRequirements,
}

impl SecurityConfig {
    /// The default security configuration.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            secure_connections: true,
            authentication: false,
            io_capability: IoCapabilities::NoInputNoOutput,
            oob_data_present: OobDataPresent::NONE,
            authentication_requirements: AuthenticationRequirements::NONE,
            bondable: true,
            auto_reply_io_capability: false,
            pairing_authorization: PairingAuthorization::Always,
            oob_data: [None; MAX_OOB_DATA],
            oob_data_discarded: [None; MAX_OOB_DATA],
            auto_security: SecurityRequirements::NONE,
        }
    }

    /// Starts security automatically after connection complete.
    ///
    /// See [`Self::auto_security`] for the exact procedure sequence and failure
    /// handling. [`SecurityRequirements::NONE`] disables automatic security.
    #[must_use]
    pub const fn with_auto_security(mut self, requirements: SecurityRequirements) -> Self {
        self.auto_security = requirements;
        self
    }

    /// Sets the local IO capability.
    #[must_use]
    pub const fn with_io_capability(mut self, io_capability: IoCapabilities) -> Self {
        self.io_capability = io_capability;
        self
    }

    /// Sets the global OOB data present flags advertised when no per-peer entry
    /// exists.
    #[must_use]
    pub const fn with_oob_data_present(mut self, present: OobDataPresent) -> Self {
        self.oob_data_present = present;
        self
    }

    /// Sets the authentication requirements reported to the peer.
    #[must_use]
    pub const fn with_authentication_requirements(
        mut self,
        requirements: AuthenticationRequirements,
    ) -> Self {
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

    /// Returns the OOB data configured for `addr`, if any.
    #[must_use]
    pub fn oob_data_for(&self, addr: BdAddr) -> Option<PeerOobData> {
        self.oob_data
            .iter()
            .flatten()
            .find(|entry| entry.addr() == addr)
            .copied()
    }

    /// Stores the OOB data for its peer, replacing any existing entry.
    ///
    /// Fresh per-peer data also clears any discard recorded for the peer by
    /// [`Self::remove_oob_data`], so the peer's OOB data is advertised again.
    ///
    /// Returns [`Error::WouldBlock`] when the table is full and the peer has no
    /// existing entry to replace.
    pub fn set_oob_data(&mut self, entry: PeerOobData) -> Result<(), Error> {
        let addr = entry.addr();
        if let Some(index) = self
            .oob_data
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|item| item.addr() == addr))
        {
            self.oob_data[index] = Some(entry);
            self.clear_oob_data_discard(addr);
            return Ok(());
        }
        if let Some(index) = self.oob_data.iter().position(Option::is_none) {
            self.oob_data[index] = Some(entry);
            self.clear_oob_data_discard(addr);
            return Ok(());
        }
        Err(Error::WouldBlock)
    }

    /// Discards the out-of-band authentication data configured for `addr`.
    ///
    /// Removes any per-peer table entry and records that `addr` has no OOB
    /// data, so [`Self::reported_oob_data_present_for`] returns
    /// [`OobDataPresent::NONE`] even when [`Self::oob_data_present`] holds a
    /// global default. Fresh per-peer data installed with [`Self::set_oob_data`]
    /// clears the discard.
    ///
    /// Vol 3 Part C §5.2.2.7: when Secure Simple Pairing fails with OOB
    /// authentication data present, both devices shall discard the OOB
    /// authentication data so the next attempt falls back to the in-band
    /// association model instead of reusing stale values.
    ///
    /// Returns whether a per-peer entry was removed or a previously undiscarded
    /// global [`Self::oob_data_present`] configuration was suppressed for
    /// `addr`.
    pub fn remove_oob_data(&mut self, addr: BdAddr) -> bool {
        let mut removed_entry = false;
        for slot in &mut self.oob_data {
            if slot.as_ref().is_some_and(|item| item.addr() == addr) {
                *slot = None;
                removed_entry = true;
                break;
            }
        }
        let advertised_global =
            self.oob_data_present != OobDataPresent::NONE && !self.oob_data_discarded_for(addr);
        self.discard_oob_data(addr);
        removed_entry || advertised_global
    }

    fn oob_data_discarded_for(&self, addr: BdAddr) -> bool {
        self.oob_data_discarded
            .iter()
            .flatten()
            .any(|peer| *peer == addr)
    }

    fn discard_oob_data(&mut self, addr: BdAddr) {
        if self.oob_data_discarded_for(addr) {
            return;
        }
        if let Some(slot) = self
            .oob_data_discarded
            .iter_mut()
            .find(|slot| slot.is_none())
        {
            *slot = Some(addr);
            return;
        }
        self.oob_data_discarded.rotate_left(1);
        self.oob_data_discarded[MAX_OOB_DATA - 1] = Some(addr);
    }

    fn clear_oob_data_discard(&mut self, addr: BdAddr) {
        for slot in &mut self.oob_data_discarded {
            if slot.is_some_and(|peer| peer == addr) {
                *slot = None;
            }
        }
    }

    /// Returns the `OOB_Data_Present` value to advertise for `addr`.
    ///
    /// This is the effective value for the link: it includes the per-peer
    /// discard recorded by [`Self::remove_oob_data`]. When a matching entry
    /// exists, the flags describe the P-192 and P-256 values it actually
    /// carries; with no matching entry the configured [`Self::oob_data_present`]
    /// value is used, so an application that manages OOB data dynamically can
    /// still advertise it and receive [`crate::Event::RemoteOobDataRequest`].
    ///
    /// Vol 2 Part C §4.2.7.1 Table 4.24: when Secure Connections is enabled,
    /// only P-256 OOB data is usable, so P-192 is never advertised (a P-192-only
    /// entry reports [`OobDataPresent::NONE`]). When Secure Connections is
    /// disabled, P-256 is not advertised.
    #[must_use]
    pub fn reported_oob_data_present_for(
        &self,
        addr: BdAddr,
        secure_connections: bool,
    ) -> OobDataPresent {
        if self.oob_data_discarded_for(addr) {
            return OobDataPresent::NONE;
        }
        let flags = match self.oob_data_for(addr) {
            Some(entry) => OobDataPresent::NONE
                .with_p192(entry.p192().is_some())
                .with_p256(entry.p256().is_some()),
            None => self.oob_data_present,
        };
        if secure_connections {
            OobDataPresent::NONE.with_p256(flags.p256())
        } else {
            OobDataPresent::NONE.with_p192(flags.p192())
        }
    }

    /// Returns whether any local OOB authentication data is configured.
    ///
    /// This is a raw configuration check: it returns `true` whenever
    /// [`Self::oob_data_present`] is not [`OobDataPresent::NONE`] or the OOB
    /// table holds an entry, without applying the Secure Connections curve
    /// filter or per-peer discard state. Use
    /// [`Self::reported_oob_data_present_for`] for the effective value
    /// advertised to a peer.
    #[must_use]
    pub fn has_configured_oob_data(&self) -> bool {
        self.oob_data_present != OobDataPresent::NONE || self.oob_data.iter().any(Option::is_some)
    }

    /// Returns whether local OOB authentication data is configured for `addr`.
    ///
    /// Like [`Self::has_configured_oob_data`], this is a raw configuration
    /// check: [`Self::oob_data_present`] counts as configured for every peer
    /// even when no per-peer entry exists, and the Secure Connections curve
    /// filter and per-peer discard state are not applied. Use
    /// [`Self::reported_oob_data_present_for`] for the effective value
    /// advertised to `addr`.
    #[must_use]
    pub fn has_configured_oob_data_for(&self, addr: BdAddr) -> bool {
        self.oob_data_present != OobDataPresent::NONE || self.oob_data_for(addr).is_some()
    }

    /// Sets how pairing prompts are authorized.
    #[must_use]
    pub const fn with_pairing_authorization(mut self, authorization: PairingAuthorization) -> Self {
        self.pairing_authorization = authorization;
        self
    }

    /// Adds P-192 out-of-band data for `addr`.
    ///
    /// Returns [`Error::WouldBlock`] when the OOB table is full.
    pub fn with_oob_data(mut self, addr: BdAddr, oob_data: OobData) -> Result<Self, Error> {
        self.set_oob_data(PeerOobData::new(addr, oob_data))?;
        Ok(self)
    }

    /// Adds P-192 and P-256 out-of-band data for `addr`.
    ///
    /// Returns [`Error::WouldBlock`] when the OOB table is full.
    pub fn with_oob_extended_data(
        mut self,
        addr: BdAddr,
        p192: OobData,
        p256: OobData,
    ) -> Result<Self, Error> {
        self.set_oob_data(PeerOobData::new(addr, p192).with_p256(p256))?;
        Ok(self)
    }

    /// Adds P-256-only out-of-band data for `addr`.
    ///
    /// Returns [`Error::WouldBlock`] when the OOB table is full.
    pub fn with_p256_oob_data(mut self, addr: BdAddr, p256: OobData) -> Result<Self, Error> {
        self.set_oob_data(PeerOobData::p256_only(addr, p256))?;
        Ok(self)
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
        assert_eq!(AuthenticationRequirements::NONE.raw(), 0x00);
        assert_eq!(AuthenticationRequirements::DEDICATED_BONDING.raw(), 0x02);
        assert_eq!(
            AuthenticationRequirements::DEDICATED_BONDING_MITM.raw(),
            0x03
        );
        assert_eq!(AuthenticationRequirements::GENERAL_BONDING.raw(), 0x04);
        assert_eq!(AuthenticationRequirements::GENERAL_BONDING_MITM.raw(), 0x05);

        // The MITM override adds bit 0 to the configured value.
        assert_eq!(
            AuthenticationRequirements::DEDICATED_BONDING.with_mitm(),
            AuthenticationRequirements::DEDICATED_BONDING_MITM
        );
        assert_eq!(
            AuthenticationRequirements::GENERAL_BONDING.with_mitm(),
            AuthenticationRequirements::GENERAL_BONDING_MITM
        );
    }

    #[test]
    fn authentication_requirement_helpers_classify_the_hci_values() {
        for raw in [0x02, 0x03, 0x04, 0x05] {
            assert!(AuthenticationRequirements::from_hci(raw).request_bonding());
        }
        for raw in [0x00, 0x01, 0x06, 0xff] {
            assert!(!AuthenticationRequirements::from_hci(raw).request_bonding());
        }

        for raw in [0x01, 0x03, 0x05] {
            assert!(AuthenticationRequirements::from_hci(raw).require_mitm());
        }
        for raw in [0x00, 0x02, 0x04] {
            assert!(!AuthenticationRequirements::from_hci(raw).require_mitm());
        }
    }

    #[test]
    fn bondable_defaults_to_true_and_can_be_disabled() {
        assert!(SecurityConfig::new().bondable);
        assert!(!SecurityConfig::new().with_bondable(false).bondable);
    }

    #[test]
    fn structured_oob_data_counts_as_configured() {
        let peer = BdAddr::new([1, 2, 3, 4, 5, 6]);
        assert!(!SecurityConfig::new().has_configured_oob_data());
        assert!(
            SecurityConfig::new()
                .with_oob_data(peer, OobData::new([0x11; 16], [0x22; 16]))
                .unwrap()
                .has_configured_oob_data()
        );
        let config = SecurityConfig {
            oob_data_present: OobDataPresent::P192,
            ..SecurityConfig::new()
        };
        assert!(config.has_configured_oob_data());
        assert!(config.has_configured_oob_data_for(peer));
    }

    #[test]
    fn configured_oob_helpers_do_not_filter_secure_connections_curves() {
        let peer = BdAddr::new([1, 2, 3, 4, 5, 6]);
        let p192_only = SecurityConfig::new()
            .with_oob_data(peer, OobData::new([0x11; 16], [0x22; 16]))
            .unwrap();
        assert!(p192_only.has_configured_oob_data());
        assert!(p192_only.has_configured_oob_data_for(peer));
        // Table 4.24 makes P-192 unusable under Secure Connections; the raw
        // configuration helper still reports it as configured.
        assert_eq!(
            p192_only.reported_oob_data_present_for(peer, true),
            OobDataPresent::NONE
        );

        let p256_only = SecurityConfig::new()
            .with_p256_oob_data(peer, OobData::new([0x33; 16], [0x44; 16]))
            .unwrap();
        assert!(p256_only.has_configured_oob_data_for(peer));
        assert_eq!(
            p256_only.reported_oob_data_present_for(peer, false),
            OobDataPresent::NONE
        );
    }

    #[test]
    fn removing_oob_data_discards_per_peer_and_global_advertisement() {
        let peer = BdAddr::new([1, 2, 3, 4, 5, 6]);
        let other = BdAddr::new([6, 5, 4, 3, 2, 1]);
        let p192 = OobData::new([0x11; 16], [0x22; 16]);
        let mut config = SecurityConfig {
            oob_data_present: OobDataPresent::P192,
            ..SecurityConfig::new()
        };

        // The dynamic path has no per-peer entry, but discarding must still
        // suppress the global fallback for this peer only.
        assert!(config.remove_oob_data(peer));
        assert_eq!(
            config.reported_oob_data_present_for(peer, false),
            OobDataPresent::NONE
        );
        assert_eq!(
            config.reported_oob_data_present_for(other, false),
            OobDataPresent::P192
        );
        assert!(!config.remove_oob_data(peer));

        // Fresh per-peer data clears the discard and advertises again.
        config.set_oob_data(PeerOobData::new(peer, p192)).unwrap();
        assert_eq!(
            config.reported_oob_data_present_for(peer, false),
            OobDataPresent::P192
        );

        // Removing a static entry also suppresses the remaining global
        // fallback for that peer.
        assert!(config.remove_oob_data(peer));
        assert_eq!(
            config.reported_oob_data_present_for(peer, false),
            OobDataPresent::NONE
        );
    }

    #[test]
    fn oob_data_is_keyed_by_peer_and_reports_its_own_flags() {
        let peer = BdAddr::new([1, 2, 3, 4, 5, 6]);
        let other = BdAddr::new([6, 5, 4, 3, 2, 1]);
        let p192 = OobData::new([0x11; 16], [0x22; 16]);
        let p256 = OobData::new([0x33; 16], [0x44; 16]);
        let config = SecurityConfig::new()
            .with_oob_extended_data(peer, p192, p256)
            .unwrap()
            .with_oob_data(other, OobData::new([0x55; 16], [0x66; 16]))
            .unwrap();

        assert_eq!(config.oob_data_for(peer).unwrap().p192(), Some(p192));
        assert_eq!(config.oob_data_for(peer).unwrap().p256(), Some(p256));
        // Table 4.24: under Secure Connections only P-256 is advertised.
        assert_eq!(
            config.reported_oob_data_present_for(peer, true),
            OobDataPresent::P256
        );
        // Table 4.24: P-192-only data is unusable under Secure Connections.
        assert_eq!(
            config.reported_oob_data_present_for(other, true),
            OobDataPresent::NONE
        );
        assert_eq!(
            config.reported_oob_data_present_for(other, false),
            OobDataPresent::P192
        );
        assert_eq!(
            config.reported_oob_data_present_for(BdAddr::new([9; 6]), true),
            OobDataPresent::NONE
        );
        // P-256 is not advertised when Secure Connections is disabled.
        let p256_only = SecurityConfig::new()
            .with_p256_oob_data(peer, p256)
            .unwrap();
        assert_eq!(
            p256_only.reported_oob_data_present_for(peer, true),
            OobDataPresent::P256
        );
        assert_eq!(
            p256_only.reported_oob_data_present_for(peer, false),
            OobDataPresent::NONE
        );

        // A dynamic (unlisted) P-192-only configuration is also suppressed
        // under Secure Connections.
        let dynamic = SecurityConfig {
            oob_data_present: OobDataPresent::P192,
            ..SecurityConfig::new()
        };
        assert_eq!(
            dynamic.reported_oob_data_present_for(peer, true),
            OobDataPresent::NONE
        );
        assert_eq!(
            dynamic.reported_oob_data_present_for(peer, false),
            OobDataPresent::P192
        );
    }

    #[test]
    fn oob_table_is_bounded_and_replaces_an_existing_peer() {
        let mut config = SecurityConfig::new();
        let p192 = OobData::new([0x11; 16], [0x22; 16]);
        for index in 0..MAX_OOB_DATA {
            let addr = BdAddr::new([index as u8, 0, 0, 0, 0, 0]);
            config.set_oob_data(PeerOobData::new(addr, p192)).unwrap();
            // Re-adding updates in place instead of consuming another slot.
            config.set_oob_data(PeerOobData::new(addr, p192)).unwrap();
        }
        let extra = BdAddr::new([0xaa; 6]);
        assert_eq!(
            config.set_oob_data(PeerOobData::new(extra, p192)),
            Err(Error::WouldBlock)
        );
        assert!(config.remove_oob_data(BdAddr::new([0, 0, 0, 0, 0, 0])));
        config.set_oob_data(PeerOobData::new(extra, p192)).unwrap();
    }
}
