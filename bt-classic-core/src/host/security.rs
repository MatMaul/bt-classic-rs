use super::*;
use crate::gap::AUTH_REQUIREMENT_MITM;
use crate::{debug, info, warn};

impl<
    const MAX_CONNECTIONS: usize,
    const MAX_L2CAP_CHANNELS: usize,
    const ACL_MTU: usize,
    const L2CAP_MTU: usize,
    const MAX_EVENTS: usize,
    const SCO_MTU: usize,
    const MAX_DEVICES: usize,
> Host<MAX_CONNECTIONS, MAX_L2CAP_CHANNELS, ACL_MTU, L2CAP_MTU, MAX_EVENTS, SCO_MTU, MAX_DEVICES>
{
    /// Requests authentication of an established link.
    ///
    /// The result is reported through [`Event::AuthenticationComplete`].
    pub fn authenticate(&mut self, now: Instant, handle: ConnHandle) -> Result<(), Error> {
        self.now = now;
        self.require_ready()?;
        let Some(connection) = self.gap.connection(handle) else {
            return Err(Error::NotFound);
        };
        if connection.security_procedure.is_some() {
            return Err(Error::WouldBlock);
        }

        self.enqueue_command(
            CommandContext::GapAuthenticate(handle),
            Command::AuthenticationRequested(handle),
        )?;
        if let Some(connection) = self.gap.connection_mut(handle) {
            connection.security_procedure = Some(SecurityProcedure::Authenticate {
                deadline: now.wrapping_add(self.config.security_timeout),
            });
        }
        Ok(())
    }

    /// Enables or disables link encryption.
    ///
    /// The outcome is reported through [`Event::EncryptionChanged`].
    pub fn encrypt(&mut self, now: Instant, handle: ConnHandle, enable: bool) -> Result<(), Error> {
        self.now = now;
        self.require_ready()?;
        let Some(connection) = self.gap.connection(handle) else {
            return Err(Error::NotFound);
        };
        if connection.security_procedure.is_some() {
            return Err(Error::WouldBlock);
        }

        self.enqueue_command(
            CommandContext::GapEncrypt { handle, enable },
            Command::SetConnectionEncryption { handle, enable },
        )?;
        if let Some(connection) = self.gap.connection_mut(handle) {
            connection.security_procedure = Some(SecurityProcedure::Encrypt {
                enable,
                deadline: now.wrapping_add(self.config.security_timeout),
            });
        }
        Ok(())
    }

    /// Queries the controller for the current encryption key size of `handle`.
    ///
    /// `Read Encryption Key Size` is mandatory for BR/EDR controllers (Vol 4
    /// Part E §7.5.7). The result arrives as a `Command Complete`; the stack
    /// updates [`SecurityState::key_size`] and emits
    /// [`Event::EncryptionChanged`] when the value changes. The query is queued
    /// behind outstanding commands, so it never displaces a security-sensitive
    /// command from the single in-flight slot.
    ///
    /// A v1 `Encryption Change` (or a v2 event without a usable key size)
    /// already triggers this query automatically. This method lets an
    /// application refresh the value on demand.
    ///
    /// Returns [`Error::NotFound`] for an unknown handle and
    /// [`Error::WouldBlock`] when a query for the handle is already pending.
    pub fn read_encryption_key_size(
        &mut self,
        now: Instant,
        handle: ConnHandle,
    ) -> Result<(), Error> {
        self.now = now;
        self.require_ready()?;
        if self.gap.connection(handle).is_none() {
            return Err(Error::NotFound);
        }
        self.enqueue_encryption_key_size_query(handle)
    }

    /// Replies to [`Event::IoCapabilityRequest`].
    pub fn reply_io_capability(&mut self, addr: BdAddr, caps: IoCapabilities) -> Result<(), Error> {
        self.require_ready()?;
        self.ensure_security_request(addr, SecurityRequestKind::IoCapability)?;

        let authentication_requirements = self.authentication_requirements_for(addr);
        self.enqueue_command(
            CommandContext::GapSecurity,
            Command::IoCapabilityRequestReply {
                addr,
                io_capability: caps,
                oob_data_present: self.config.security.oob_data_present,
                authentication_requirements,
            },
        )?;
        self.consume_pairing_authentication_requirements(addr);
        let _ = self
            .gap
            .take_security_request(addr, SecurityRequestKind::IoCapability);
        Ok(())
    }

    /// Requests MITM-protected authentication for the next pairing of `addr`.
    ///
    /// Vol 4 Part E §7.7.23: when the host rejects a stored link key because
    /// the requested service needs an authenticated key, it should report one
    /// of the `MITM Protection Required` options in the following
    /// `IO Capability Request Reply`. The override is merged with the
    /// configured [`SecurityConfig::authentication_requirements`] and consumed
    /// by the next IO capability reply for `addr`, whether it is answered
    /// automatically or through [`Self::reply_io_capability`].
    pub fn request_mitm_protection(&mut self, addr: BdAddr) {
        self.pairing_authentication_requirements = Some((
            addr,
            self.config.security.authentication_requirements | AUTH_REQUIREMENT_MITM,
        ));
    }

    /// Accepts or rejects [`Event::UserConfirmationRequest`].
    pub fn reply_user_confirmation(&mut self, addr: BdAddr, accept: bool) -> Result<(), Error> {
        self.require_ready()?;
        self.ensure_security_request(addr, SecurityRequestKind::UserConfirmation)?;

        let command = if accept {
            Command::UserConfirmationRequestReply(addr)
        } else {
            Command::UserConfirmationRequestNegativeReply(addr)
        };
        self.enqueue_command(CommandContext::GapSecurity, command)?;
        let _ = self
            .gap
            .take_security_request(addr, SecurityRequestKind::UserConfirmation);
        Ok(())
    }

    /// Replies to [`Event::UserPasskeyRequest`].
    pub fn reply_passkey(&mut self, addr: BdAddr, passkey: u32) -> Result<(), Error> {
        self.require_ready()?;
        if passkey > 999_999 {
            return Err(Error::InvalidParameter);
        }
        self.ensure_security_request(addr, SecurityRequestKind::UserPasskey)?;

        self.enqueue_command(
            CommandContext::GapSecurity,
            Command::UserPasskeyRequestReply { addr, passkey },
        )?;
        let _ = self
            .gap
            .take_security_request(addr, SecurityRequestKind::UserPasskey);
        Ok(())
    }

    /// Replies to [`Event::PinCodeRequest`] with a legacy PIN code.
    pub fn reply_pin(&mut self, addr: BdAddr, pin: &[u8]) -> Result<(), Error> {
        self.require_ready()?;
        let pin = PinCode::new(pin)?;
        self.ensure_security_request(addr, SecurityRequestKind::PinCode)?;

        self.enqueue_command(
            CommandContext::GapSecurity,
            Command::PinCodeRequestReply { addr, pin },
        )?;
        let _ = self
            .gap
            .take_security_request(addr, SecurityRequestKind::PinCode);
        Ok(())
    }

    /// Replies to [`Event::LinkKeyRequest`] with an application-owned key.
    pub fn reply_link_key(&mut self, addr: BdAddr, key: &LinkKey) -> Result<(), Error> {
        self.require_ready()?;
        self.ensure_security_request(addr, SecurityRequestKind::LinkKey)?;

        self.enqueue_command(
            CommandContext::GapSecurity,
            Command::LinkKeyRequestReply { addr, key: *key },
        )?;
        let _ = self
            .gap
            .take_security_request(addr, SecurityRequestKind::LinkKey);
        Ok(())
    }

    /// Rejects the outstanding security request for `addr`.
    ///
    /// `reason` is used by the IO capability negative reply; the other negative
    /// replies carry no reason parameter. This also rejects a pairing prompt
    /// held for [`Event::PairingRequest`].
    pub fn reject_pairing(&mut self, addr: BdAddr, reason: Status) -> Result<(), Error> {
        self.require_ready()?;
        if let Some(pending) = self.gap.take_pending_pairing(addr) {
            let command = negative_security_reply(pending.kind, addr, reason);
            self.enqueue_command(CommandContext::GapSecurity, command)?;
            return Ok(());
        }
        let request = self
            .gap
            .pending_security
            .iter()
            .find(|pending| pending.addr == addr)
            .copied()
            .ok_or(Error::NotFound)?;

        let command = negative_security_reply(request.kind, addr, reason);
        self.enqueue_command(CommandContext::GapSecurity, command)?;
        let _ = self.gap.take_any_security_request(addr);
        Ok(())
    }

    /// Accepts a pairing request reported as [`Event::PairingRequest`].
    ///
    /// Marks the link as authorized and releases the held controller prompt, so
    /// the normal prompt sequence (IO capability, confirmation, and so on)
    /// continues. Calling this with no held prompt still authorizes the link.
    pub fn accept_pairing(&mut self, addr: BdAddr) -> Result<(), Error> {
        self.require_ready()?;
        if let Some(connection) = self.gap.connection_mut_by_addr(addr) {
            connection.pairing_authorized = true;
        }
        if let Some(pending) = self.gap.take_pending_pairing(addr) {
            info!(
                "security",
                "pairing authorized",
                text("addr"),
                hex(&addr.octets())
            );
            self.emit_security_prompt(pending.kind, addr);
        }
        Ok(())
    }

    fn ensure_security_request(
        &self,
        addr: BdAddr,
        kind: SecurityRequestKind,
    ) -> Result<(), Error> {
        if self.gap.security_request(addr, kind).is_some() {
            Ok(())
        } else if self
            .gap
            .pending_security
            .iter()
            .any(|pending| pending.addr == addr)
        {
            Err(Error::UnexpectedEvent)
        } else {
            Err(Error::NotFound)
        }
    }

    pub(super) fn handle_link_key_request(&mut self, addr: BdAddr) {
        info!(
            "security",
            "link key requested",
            text("addr"),
            hex(&addr.octets())
        );
        self.gap.push_security_request(PendingSecurityRequest {
            addr,
            kind: SecurityRequestKind::LinkKey,
        });
        self.push_event(EventMeta::LinkKeyRequest { addr });
    }

    pub(super) fn handle_pin_code_request(&mut self, addr: BdAddr) {
        if self.gate_pairing(addr, SecurityRequestKind::PinCode) {
            return;
        }
        self.emit_pin_code_request(addr);
    }

    fn emit_pin_code_request(&mut self, addr: BdAddr) {
        info!(
            "security",
            "pin code requested",
            text("addr"),
            hex(&addr.octets())
        );
        self.gap.push_security_request(PendingSecurityRequest {
            addr,
            kind: SecurityRequestKind::PinCode,
        });
        self.push_event(EventMeta::PinCodeRequest { addr });
    }

    pub(super) fn handle_io_capability_request(&mut self, addr: BdAddr) {
        if self.gate_pairing(addr, SecurityRequestKind::IoCapability) {
            return;
        }
        self.emit_io_capability_request(addr);
    }

    fn emit_io_capability_request(&mut self, addr: BdAddr) {
        if self.config.security.auto_reply_io_capability {
            let command = Command::IoCapabilityRequestReply {
                addr,
                io_capability: self.config.security.io_capability,
                oob_data_present: self.config.security.oob_data_present,
                authentication_requirements: self.authentication_requirements_for(addr),
            };
            if self
                .enqueue_command(CommandContext::GapSecurity, command)
                .is_ok()
            {
                self.consume_pairing_authentication_requirements(addr);
                debug!(
                    "security",
                    "io capability auto reply",
                    text("addr"),
                    hex(&addr.octets()),
                    u8("capability", self.config.security.io_capability.to_hci())
                );
                return;
            }
        }

        self.gap.push_security_request(PendingSecurityRequest {
            addr,
            kind: SecurityRequestKind::IoCapability,
        });
        self.push_event(EventMeta::IoCapabilityRequest { addr });
    }

    /// Returns the authentication requirements to report for `addr`,
    /// preferring a pending §7.7.23 MITM override.
    fn authentication_requirements_for(&self, addr: BdAddr) -> u8 {
        match self.pairing_authentication_requirements {
            Some((pending, requirements)) if pending == addr => requirements,
            _ => self.config.security.authentication_requirements,
        }
    }

    /// Clears the pending MITM override once it has been reported.
    fn consume_pairing_authentication_requirements(&mut self, addr: BdAddr) {
        if matches!(
            self.pairing_authentication_requirements,
            Some((pending, _)) if pending == addr
        ) {
            self.pairing_authentication_requirements = None;
        }
    }

    /// Holds a pairing prompt for the application, returning whether it was
    /// gated.
    ///
    /// Only the first prompt of a pairing attempt is gated: once
    /// [`Self::accept_pairing`] authorizes the link, the remaining prompts are
    /// answered through the normal sequence.
    fn gate_pairing(&mut self, addr: BdAddr, kind: SecurityRequestKind) -> bool {
        if self.config.security.pairing_authorization != PairingAuthorization::AppDecision {
            return false;
        }
        if self
            .gap
            .connection_by_addr(addr)
            .is_some_and(|connection| connection.pairing_authorized)
        {
            return false;
        }
        info!(
            "security",
            "pairing authorization requested",
            text("addr"),
            hex(&addr.octets())
        );
        self.gap.push_pending_pairing(PendingPairing { addr, kind });
        self.push_event(EventMeta::PairingRequest { addr });
        true
    }

    /// Releases the pairing prompt held for `addr` after an application
    /// acceptance.
    fn emit_security_prompt(&mut self, kind: SecurityRequestKind, addr: BdAddr) {
        match kind {
            SecurityRequestKind::PinCode => self.emit_pin_code_request(addr),
            SecurityRequestKind::IoCapability => self.emit_io_capability_request(addr),
            SecurityRequestKind::UserPasskey => self.emit_user_passkey_request(addr),
            _ => {}
        }
    }

    pub(super) fn handle_io_capability_response(
        &mut self,
        addr: BdAddr,
        io_capability: u8,
        oob_data_present: u8,
        authentication_requirements: u8,
    ) {
        if let Some(connection) = self.gap.connection_mut_by_addr(addr) {
            connection.remote_io_capability = Some(io_capability);
            connection.remote_oob_data_present = oob_data_present;
            connection.remote_authentication_requirements = authentication_requirements;
        }
    }

    pub(super) fn handle_user_confirmation_request(&mut self, addr: BdAddr, numeric_value: u32) {
        self.gap.push_security_request(PendingSecurityRequest {
            addr,
            kind: SecurityRequestKind::UserConfirmation,
        });
        self.push_event(EventMeta::UserConfirmationRequest {
            addr,
            numeric_value,
        });
    }

    pub(super) fn handle_user_passkey_request(&mut self, addr: BdAddr) {
        if self.gate_pairing(addr, SecurityRequestKind::UserPasskey) {
            return;
        }
        self.emit_user_passkey_request(addr);
    }

    fn emit_user_passkey_request(&mut self, addr: BdAddr) {
        self.gap.push_security_request(PendingSecurityRequest {
            addr,
            kind: SecurityRequestKind::UserPasskey,
        });
        self.push_event(EventMeta::UserPasskeyRequest { addr });
    }

    pub(super) fn handle_remote_oob_data_request(&mut self, addr: BdAddr) {
        let command = match self.config.security.oob_data {
            Some(oob) => Command::RemoteOobDataRequestReply {
                addr,
                c: *oob.c(),
                r: *oob.r(),
            },
            None => Command::RemoteOobDataRequestNegativeReply(addr),
        };
        let _ = self.enqueue_command(CommandContext::GapSecurity, command);
    }

    pub(super) fn handle_link_key_notification(
        &mut self,
        addr: BdAddr,
        key: LinkKey,
        key_type: LinkKeyType,
    ) {
        if let Some(connection) = self.gap.connection_mut_by_addr(addr) {
            connection.security.bonded = true;
            // Record the key type so the GAP level check can rank the link.
            // A changed combination key keeps the type it replaces because the
            // changed key preserves that key's strength.
            if key_type != LinkKeyType::ChangedCombination {
                connection.security.key_type = Some(key_type);
            }
            match key_type {
                LinkKeyType::AuthenticatedCombination
                | LinkKeyType::AuthenticatedCombinationP256 => {
                    connection.security.authenticated = true;
                    connection.security.mitm_protected = true;
                }
                // A changed combination key keeps the authentication
                // properties of the key it replaces.
                LinkKeyType::ChangedCombination => {}
                // Every other key type is either legacy (unit/combination) or
                // explicitly unauthenticated (Just Works / debug). Clear both
                // flags so a previous authenticated pairing cannot leak into
                // this one.
                LinkKeyType::Combination
                | LinkKeyType::LocalUnit
                | LinkKeyType::RemoteUnit
                | LinkKeyType::DebugCombination
                | LinkKeyType::UnauthenticatedCombination
                | LinkKeyType::UnauthenticatedCombinationP256 => {
                    connection.security.authenticated = false;
                    connection.security.mitm_protected = false;
                }
            }
        }
        self.sync_l2cap_security_by_addr(addr);
        info!(
            "security",
            "link key stored",
            text("addr"),
            hex(&addr.octets())
        );
        self.push_event(EventMeta::LinkKeyNotification {
            addr,
            key,
            key_type,
        });
    }

    pub(super) fn handle_simple_pairing_complete(&mut self, status: Status, addr: BdAddr) {
        let handle = self
            .gap
            .connection_by_addr(addr)
            .map(|connection| connection.handle);
        let mut changed = false;
        if let Some(connection) = self.gap.connection_mut_by_addr(addr) {
            if !status.is_success() {
                connection.security.authenticated = false;
                connection.security.mitm_protected = false;
            }
            // A successful Simple Pairing Complete only ends the SSP phases
            // 1-4. The controller follows it with `Link Key Notification`
            // (which reports the key type) and `Authentication Complete`
            // (which finishes Phase 5). Do not assert authenticated or
            // MITM-protected here: the key type decides whether the link is
            // authenticated, per the locally requested requirements.
            // The pairing phase is over, but an `Authentication Requested`
            // procedure is still outstanding: the controller follows this event
            // with `Authentication Complete`. Clearing it here would let a host
            // start another security procedure (typically encryption) too early;
            // some controllers then drop that command, leaving the host waiting
            // for a completion that never comes. The completion or the security
            // timeout clears the procedure instead.
            if !matches!(
                connection.security_procedure,
                Some(SecurityProcedure::Authenticate { .. })
            ) {
                connection.security_procedure = None;
            }
            changed = true;
        }
        if changed {
            self.sync_l2cap_security_by_addr(addr);
        }
        if !status.is_success() {
            // Vol 3 Part C §5.2.2.2: a failed pairing is conclusive, so any
            // inbound request held with a Pending response is refused now.
            if let Some(handle) = handle {
                let effects = self
                    .l2cap
                    .security_failed(handle, ConnectionResult::SecurityBlock);
                self.push_l2cap_effects(effects);
            }
        }
        if status.is_success() {
            info!(
                "security",
                "pairing complete",
                text("addr"),
                hex(&addr.octets())
            );
        } else {
            warn!(
                "security",
                "pairing failed",
                text("addr"),
                hex(&addr.octets()),
                u8("status", status.raw())
            );
        }
        let security = self
            .gap
            .connection_by_addr(addr)
            .map(|connection| connection.security)
            .unwrap_or_default();
        self.push_event(EventMeta::AuthenticationComplete {
            handle,
            addr,
            status,
            security,
        });
    }

    pub(super) fn handle_authentication_complete(&mut self, status: Status, handle: ConnHandle) {
        let addr = self
            .gap
            .connection(handle)
            .map(|connection| connection.addr)
            .unwrap_or(BdAddr::NULL);
        if let Some(connection) = self.gap.connection_mut(handle) {
            connection.security.authenticated = status.is_success();
            if !status.is_success() {
                connection.security.mitm_protected = false;
            }
            // Only the authentication procedure completes here. A pending
            // encryption request keeps its own deadline, so a late or lost
            // completion still surfaces through the security timeout instead of
            // silently wedging the host's security state machine.
            if matches!(
                connection.security_procedure,
                Some(SecurityProcedure::Authenticate { .. })
            ) {
                connection.security_procedure = None;
            }
        }
        self.sync_l2cap_security(handle);
        if !status.is_success() {
            // A failed authentication is conclusive for the security procedure
            // the retained channel was waiting on.
            let effects = self
                .l2cap
                .security_failed(handle, ConnectionResult::SecurityBlock);
            self.push_l2cap_effects(effects);
        }
        if status.is_success() {
            info!(
                "security",
                "authentication complete",
                u16("handle", handle.raw())
            );
        } else {
            warn!(
                "security",
                "authentication failed",
                u16("handle", handle.raw()),
                u8("status", status.raw())
            );
        }
        let security = self
            .gap
            .connection(handle)
            .map(|connection| connection.security)
            .unwrap_or_default();
        self.push_event(EventMeta::AuthenticationComplete {
            handle: Some(handle),
            addr,
            status,
            security,
        });
    }

    pub(super) fn handle_encryption_change(
        &mut self,
        status: Status,
        handle: ConnHandle,
        encryption: EncryptionEnabled,
        key_size: Option<u8>,
    ) {
        let Some(connection) = self.gap.connection_mut(handle) else {
            return;
        };
        let mut query_key_size = false;
        if status.is_success() {
            // The v1 event has no key size, and a v2 key size outside the
            // mandated range is not trustworthy. Keep the state's unknown
            // marker (zero) instead of guessing that a 16-octet key was
            // negotiated, and ask the controller for the real value.
            let usable_key_size = key_size.filter(|size| (0x07..=0x10).contains(size));
            connection.security.encryption = encryption;
            connection.security.encrypted = encryption.is_enabled();
            connection.security.key_size = if encryption.is_enabled() {
                usable_key_size.unwrap_or(0)
            } else {
                0
            };
            query_key_size = encryption.is_enabled() && usable_key_size.is_none();
        }
        // Only the encryption procedure completes here. `Encryption Change` is
        // generated on both devices, so a peer-triggered change can arrive while
        // an `Authentication Requested` procedure is still outstanding; that
        // procedure keeps its own completion and deadline (mirroring the guards
        // in the authentication and pairing handlers).
        if matches!(
            connection.security_procedure,
            Some(SecurityProcedure::Encrypt { .. })
        ) {
            connection.security_procedure = None;
        }
        let security = connection.security;
        self.sync_l2cap_security(handle);
        if status.is_success() {
            info!(
                "security",
                "link encryption changed",
                u16("handle", handle.raw()),
                bool("encrypted", security.encrypted)
            );
        } else {
            warn!(
                "security",
                "encryption procedure failed",
                u16("handle", handle.raw()),
                u8("status", status.raw())
            );
        }
        self.push_event(EventMeta::EncryptionChanged {
            handle,
            encryption: security.encryption,
            key_size: key_size_or_unknown(security.key_size),
            security,
        });
        if query_key_size {
            // Append to the command queue; the scheduler keeps the single
            // in-flight slot and any security-sensitive command ahead of it.
            let _ = self.enqueue_encryption_key_size_query(handle);
        }
    }

    /// Applies a `Read Encryption Key Size` command completion.
    pub(super) fn handle_read_encryption_key_size_complete(
        &mut self,
        expected: ConnHandle,
        params: &[u8],
    ) -> Result<(), Error> {
        let complete = event::ReadEncryptionKeySizeComplete::parse(params)?;
        if !complete.status.is_success() {
            debug!(
                "security",
                "read encryption key size failed",
                u16("handle", expected.raw()),
                u8("status", complete.status.raw())
            );
            return Ok(());
        }
        if complete.handle != expected {
            warn!(
                "security",
                "read encryption key size handle mismatch",
                u16("expected", expected.raw()),
                u16("returned", complete.handle.raw())
            );
            return Ok(());
        }
        let Some(key_size) = complete.key_size else {
            warn!(
                "security",
                "read encryption key size out of range",
                u16("handle", expected.raw())
            );
            return Ok(());
        };
        let Some(connection) = self.gap.connection_mut(expected) else {
            return Ok(());
        };
        // A completion that races a later "encryption off" must not resurrect
        // a key size on an unencrypted link.
        if !connection.security.encrypted || connection.security.key_size == key_size {
            return Ok(());
        }
        connection.security.key_size = key_size;
        let security = connection.security;
        self.sync_l2cap_security(expected);
        info!(
            "security",
            "encryption key size",
            u16("handle", expected.raw()),
            u8("key_size", key_size)
        );
        self.push_event(EventMeta::EncryptionChanged {
            handle: expected,
            encryption: security.encryption,
            key_size: Some(key_size),
            security,
        });
        Ok(())
    }

    pub(super) fn expire_security_procedures(&mut self, now: Instant) {
        let mut expired = [None; MAX_CONNECTIONS];
        let mut count = 0;
        for connection in self.gap.connections.iter().flatten() {
            let Some(procedure) = connection.security_procedure else {
                continue;
            };
            if Instant::reached(now, procedure.deadline()) {
                expired[count] = Some((connection.handle, procedure));
                count += 1;
            }
        }

        for entry in expired.into_iter().flatten() {
            let (handle, procedure) = entry;
            self.clear_security_procedure(handle);
            match procedure {
                SecurityProcedure::Authenticate { .. } => {
                    self.emit_authentication_result(handle, Status::HOST_TIMEOUT);
                }
                SecurityProcedure::Encrypt { .. } => self.emit_encryption_state(handle),
            }
        }
    }

    pub(super) fn clear_security_procedure(&mut self, handle: ConnHandle) {
        if let Some(connection) = self.gap.connection_mut(handle) {
            connection.security_procedure = None;
        }
    }

    pub(super) fn emit_authentication_result(&mut self, handle: ConnHandle, status: Status) {
        let addr = self
            .gap
            .connection(handle)
            .map(|connection| connection.addr)
            .unwrap_or(BdAddr::NULL);
        if let Some(connection) = self.gap.connection_mut(handle)
            && !status.is_success()
        {
            connection.security.authenticated = false;
            connection.security.mitm_protected = false;
        }
        self.sync_l2cap_security(handle);
        if !status.is_success() {
            // The security procedure timed out; refuse any request that was
            // held pending on it instead of leaving the peer waiting.
            let effects = self
                .l2cap
                .security_failed(handle, ConnectionResult::SecurityBlock);
            self.push_l2cap_effects(effects);
        }
        let security = self
            .gap
            .connection(handle)
            .map(|connection| connection.security)
            .unwrap_or_default();
        self.push_event(EventMeta::AuthenticationComplete {
            handle: Some(handle),
            addr,
            status,
            security,
        });
    }

    pub(super) fn emit_encryption_state(&mut self, handle: ConnHandle) {
        if let Some(connection) = self.gap.connection(handle) {
            let security = connection.security;
            self.push_event(EventMeta::EncryptionChanged {
                handle,
                encryption: security.encryption,
                key_size: key_size_or_unknown(security.key_size),
                security,
            });
        }
    }

    fn sync_l2cap_security(&mut self, handle: ConnHandle) {
        if let Some(security) = self
            .gap
            .connection(handle)
            .map(|connection| connection.security)
        {
            let effects = self.l2cap.set_security(handle, security, self.now);
            self.push_l2cap_effects(effects);
        }
    }

    fn sync_l2cap_security_by_addr(&mut self, addr: BdAddr) {
        if let Some(connection) = self.gap.connection_by_addr(addr) {
            let handle = connection.handle;
            self.sync_l2cap_security(handle);
        }
    }
}

/// Maps the state's zero-means-unknown key size onto an optional value.
const fn key_size_or_unknown(key_size: u8) -> Option<u8> {
    if key_size == 0 { None } else { Some(key_size) }
}

/// Builds the negative reply that aborts the controller prompt of `kind`.
fn negative_security_reply(kind: SecurityRequestKind, addr: BdAddr, reason: Status) -> Command {
    match kind {
        SecurityRequestKind::LinkKey => Command::LinkKeyRequestNegativeReply(addr),
        SecurityRequestKind::PinCode => Command::PinCodeRequestNegativeReply(addr),
        SecurityRequestKind::IoCapability => {
            Command::IoCapabilityRequestNegativeReply { addr, reason }
        }
        SecurityRequestKind::UserConfirmation => {
            Command::UserConfirmationRequestNegativeReply(addr)
        }
        SecurityRequestKind::UserPasskey => Command::UserPasskeyRequestNegativeReply(addr),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link_handle() -> ConnHandle {
        ConnHandle::new(1).expect("valid handle")
    }

    /// Builds a host with a single established connection whose outstanding
    /// security procedure is `procedure`.
    fn host_with_procedure(procedure: Option<SecurityProcedure>) -> Host {
        let mut host = Host::new(HostConfig::default());
        assert!(
            host.gap
                .insert_connection(Connection {
                    handle: link_handle(),
                    addr: BdAddr::new([0x01, 0x02, 0x03, 0x04, 0x05, 0x06]),
                    role: Role::Central,
                    encryption_enabled: false,
                    security: SecurityState::NONE,
                    security_procedure: procedure,
                    pairing_authorized: false,
                    remote_io_capability: None,
                    remote_oob_data_present: 0,
                    remote_authentication_requirements: 0,
                    features: None,
                    extended_features: [None; 2],
                    max_feature_page: 0,
                    version: None,
                    link_info: None,
                    disconnecting: false,
                    outstanding_acl: 0,
                    host_completions: 0,
                })
                .is_some()
        );
        host
    }

    fn assert_encryption_event(host: &mut Host) {
        assert!(matches!(
            host.poll_event(),
            Some(Event::EncryptionChanged {
                handle,
                encryption: EncryptionEnabled::OnAesCcm,
                key_size: Some(16),
                ..
            }) if handle == link_handle()
        ));
    }

    #[test]
    fn encryption_change_completes_an_encrypt_procedure() {
        let mut host = host_with_procedure(Some(SecurityProcedure::Encrypt {
            enable: true,
            deadline: Instant::from_micros(1),
        }));

        host.handle_encryption_change(
            Status::SUCCESS,
            link_handle(),
            EncryptionEnabled::OnAesCcm,
            Some(16),
        );

        assert!(
            host.gap
                .connection(link_handle())
                .expect("connection")
                .security_procedure
                .is_none()
        );
        let security = host.security(link_handle()).expect("security");
        assert!(security.encrypted);
        assert_eq!(security.encryption, EncryptionEnabled::OnAesCcm);
        assert_eq!(security.key_size, 16);
        assert_encryption_event(&mut host);
    }

    #[test]
    fn encryption_change_keeps_an_outstanding_authenticate_procedure() {
        let deadline = Instant::from_micros(42);
        let mut host = host_with_procedure(Some(SecurityProcedure::Authenticate { deadline }));

        // `Encryption Change` is generated on both devices, so this event may be
        // unrelated to any encryption request this host issued.
        host.handle_encryption_change(
            Status::SUCCESS,
            link_handle(),
            EncryptionEnabled::OnAesCcm,
            Some(16),
        );

        assert!(matches!(
            host.gap
                .connection(link_handle())
                .expect("connection")
                .security_procedure,
            Some(SecurityProcedure::Authenticate { deadline: kept }) if kept == deadline
        ));
        let security = host.security(link_handle()).expect("security");
        assert!(security.encrypted);
        assert_eq!(security.key_size, 16);
        assert_encryption_event(&mut host);
    }

    #[test]
    fn encryption_change_without_a_procedure_leaves_none_outstanding() {
        let mut host = host_with_procedure(None);

        host.handle_encryption_change(
            Status::SUCCESS,
            link_handle(),
            EncryptionEnabled::OnAesCcm,
            Some(16),
        );

        assert!(
            host.gap
                .connection(link_handle())
                .expect("connection")
                .security_procedure
                .is_none()
        );
        let security = host.security(link_handle()).expect("security");
        assert!(security.encrypted);
        assert_eq!(security.key_size, 16);
        assert_encryption_event(&mut host);
    }
}
