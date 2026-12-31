use super::*;
use crate::gap::OobData;
use bt_core::AuthenticationRequirements;
use bt_core::{debug, info, warn};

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

    /// Starts the procedures selected by [`SecurityConfig::auto_security`] for
    /// a freshly connected link.
    ///
    /// Called from the connection-complete path. The requirements decide the
    /// sequence: authentication first (then encryption once it completes), or
    /// encryption alone when authentication is not required. A best-effort
    /// start: a full command queue drops the request rather than failing the
    /// link, and the application can still call [`Self::authenticate`] or
    /// [`Self::encrypt`] itself.
    pub(super) fn start_auto_security(&mut self, handle: ConnHandle) {
        let requirements = self.config.security.auto_security;
        if requirements == SecurityRequirements::NONE {
            return;
        }
        let Some(connection) = self.gap.connection(handle) else {
            return;
        };
        let encrypted = connection.security.encrypted();
        if requirements.requires_authentication() {
            let now = self.now;
            if self.authenticate(now, handle).is_err() {
                debug!(
                    "security",
                    "automatic authentication not started",
                    u16("handle", handle.raw())
                );
            }
        } else if requirements.requires_encryption() && !encrypted {
            let now = self.now;
            if self.encrypt(now, handle, true).is_err() {
                debug!(
                    "security",
                    "automatic encryption not started",
                    u16("handle", handle.raw())
                );
            }
        }
    }

    /// Continues [`SecurityConfig::auto_security`] after authentication
    /// completes by enabling encryption when the policy requires it.
    ///
    /// Called from every completion that establishes authentication:
    /// `Authentication Complete`, `Simple Pairing Complete`, and
    /// `Link Key Notification`. An outstanding security procedure (for
    /// example an initiator still waiting for `Authentication Complete`)
    /// keeps encryption from starting early.
    pub(super) fn continue_auto_security(&mut self, handle: ConnHandle, status: Status) {
        if !status.is_success() || !self.config.security.auto_security.requires_encryption() {
            return;
        }
        let Some(connection) = self.gap.connection(handle) else {
            return;
        };
        if connection.security.encrypted() || connection.security_procedure.is_some() {
            return;
        }
        let now = self.now;
        if self.encrypt(now, handle, true).is_err() {
            debug!(
                "security",
                "automatic encryption not started",
                u16("handle", handle.raw())
            );
        }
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
    /// already triggers this query automatically, as does a `Connection
    /// Complete` that reports encryption enabled. This method lets an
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
    ///
    /// In non-bondable mode a peer whose recorded `Authentication_Requirements`
    /// requests dedicated or general bonding is declined with `Pairing Not
    /// Allowed` instead of receiving the local IO capability (Vol 3 Part C
    /// §4.3.1.1); the method still succeeds because the request was answered.
    ///
    /// `caps` is the capability actually advertised, and the host derives the
    /// expected association model and MITM rejection decision from it rather
    /// than from [`crate::SecurityConfig::io_capability`].
    pub fn reply_io_capability(&mut self, addr: BdAddr, caps: IoCapabilities) -> Result<(), Error> {
        self.require_ready()?;
        self.ensure_security_request(addr, SecurityRequestKind::IoCapability)?;

        if let Some(reason) = self.io_capability_rejection(addr, caps) {
            self.enqueue_command(
                CommandContext::GapSecurity(SecurityReply::Request {
                    addr,
                    kind: SecurityRequestKind::IoCapability,
                }),
                Command::IoCapabilityRequestNegativeReply { addr, reason },
            )?;
            return Ok(());
        }

        let authentication_requirements = self.authentication_requirements_for(addr);
        let oob_data_present = self.reported_oob_data_present_for(addr);
        self.enqueue_command(
            CommandContext::GapSecurity(SecurityReply::Request {
                addr,
                kind: SecurityRequestKind::IoCapability,
            }),
            Command::IoCapabilityRequestReply {
                addr,
                io_capability: caps,
                oob_data_present,
                authentication_requirements,
            },
        )?;
        // Derive the association model and key verification from the values
        // actually advertised.
        if let Some(connection) = self.gap.connection_mut_by_addr(addr) {
            connection.local_io_capability = Some(caps);
            connection.local_authentication_requirements = Some(authentication_requirements);
            connection.local_oob_data_present = Some(oob_data_present);
        }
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
    /// automatically or through [`Self::reply_io_capability`]. The advertised
    /// value is also retained on the link so the resulting link key is still
    /// verified after the one-shot override is consumed.
    pub fn request_mitm_protection(&mut self, addr: BdAddr) {
        self.pairing_authentication_requirements = Some((
            addr,
            self.config.security.authentication_requirements.with_mitm(),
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
        self.enqueue_command(
            CommandContext::GapSecurity(SecurityReply::Request {
                addr,
                kind: SecurityRequestKind::UserConfirmation,
            }),
            command,
        )?;
        Ok(())
    }

    /// Replies to [`Event::UserPasskeyRequest`].
    ///
    /// The passkey is a validated [`Passkey`], so an out-of-range numeric
    /// value cannot reach the controller.
    pub fn reply_passkey(&mut self, addr: BdAddr, passkey: Passkey) -> Result<(), Error> {
        self.require_ready()?;
        self.ensure_security_request(addr, SecurityRequestKind::UserPasskey)?;

        self.enqueue_command(
            CommandContext::GapSecurity(SecurityReply::Request {
                addr,
                kind: SecurityRequestKind::UserPasskey,
            }),
            Command::UserPasskeyRequestReply { addr, passkey },
        )?;
        Ok(())
    }

    /// Replies to [`Event::RemoteOobDataRequest`] with the remote device's OOB
    /// Hash C and Randomizer R values.
    ///
    /// `p192` carries the Secure Simple Pairing OOB data and `p256` the Secure
    /// Connections OOB data. The stack selects the wire command from the
    /// controller's Secure Connections support (Vol 4 Part E §7.7.44): when it
    /// is available the extended reply carries both pairs, with zeros for a
    /// missing one (§7.1.53); otherwise the legacy reply carries `p192` only.
    ///
    /// Returns [`Error::InvalidParameter`] when neither pair is supplied, or
    /// when only `p256` is supplied without Secure Connections support (the
    /// legacy command cannot carry it).
    pub fn reply_oob_data(
        &mut self,
        addr: BdAddr,
        p192: Option<OobData>,
        p256: Option<OobData>,
    ) -> Result<(), Error> {
        self.require_ready()?;
        self.ensure_security_request(addr, SecurityRequestKind::RemoteOobData)?;
        if p192.is_none() && p256.is_none() {
            return Err(Error::InvalidParameter);
        }
        let command = self
            .remote_oob_reply_command(addr, p192, p256)
            .ok_or(Error::InvalidParameter)?;
        self.enqueue_command(
            CommandContext::GapSecurity(SecurityReply::Request {
                addr,
                kind: SecurityRequestKind::RemoteOobData,
            }),
            command,
        )?;
        Ok(())
    }

    /// Builds the reply for the remote device's OOB data, if it can be carried.
    ///
    /// A P-256-only value cannot be sent without Secure Connections support
    /// because the legacy command has no field for it.
    fn remote_oob_reply_command(
        &self,
        addr: BdAddr,
        p192: Option<OobData>,
        p256: Option<OobData>,
    ) -> Option<Command> {
        if self.hci.secure_connections_host_support {
            let (c_192, r_192) = p192
                .map(|p192| (*p192.c(), *p192.r()))
                .unwrap_or(([0; 16], [0; 16]));
            let (c_256, r_256) = p256
                .map(|p256| (*p256.c(), *p256.r()))
                .unwrap_or(([0; 16], [0; 16]));
            Some(Command::RemoteOobExtendedDataRequestReply {
                addr,
                c_192,
                r_192,
                c_256,
                r_256,
            })
        } else {
            let p192 = p192?;
            Some(Command::RemoteOobDataRequestReply {
                addr,
                c: *p192.c(),
                r: *p192.r(),
            })
        }
    }

    /// Replies to [`Event::PinCodeRequest`] with a legacy PIN code.
    pub fn reply_pin(&mut self, addr: BdAddr, pin: &[u8]) -> Result<(), Error> {
        self.require_ready()?;
        let pin = PinCode::new(pin)?;
        self.ensure_security_request(addr, SecurityRequestKind::PinCode)?;

        self.enqueue_command(
            CommandContext::GapSecurity(SecurityReply::Request {
                addr,
                kind: SecurityRequestKind::PinCode,
            }),
            Command::PinCodeRequestReply { addr, pin },
        )?;
        Ok(())
    }

    /// Replies to [`Event::LinkKeyRequest`] with an application-owned key.
    ///
    /// `key_type` is the type reported with the key when it was first created,
    /// or `None` when the application does not know it. Vol 4 Part E §7.7.24
    /// makes the host responsible for remembering the type prior to a link-key
    /// change, so the host records it on the link: a later `Link Key
    /// Notification` reporting [`LinkKeyType::ChangedCombination`] then keeps
    /// the strength of the key it replaces instead of forgetting it. A key
    /// whose type is unknown cannot prove a Level 2+ link-key requirement.
    ///
    /// Returns [`Error::InvalidParameter`] for the all-zero key: it is not a
    /// usable secret and must never be sent to the controller.
    pub fn reply_link_key(
        &mut self,
        addr: BdAddr,
        key: &LinkKey,
        key_type: Option<LinkKeyType>,
    ) -> Result<(), Error> {
        self.require_ready()?;
        self.ensure_security_request(addr, SecurityRequestKind::LinkKey)?;
        // An all-zero key is never a usable secret, so never send one to the
        // controller. The pending request is left in place so the application
        // can still reject the pairing instead.
        if key.is_zero() {
            return Err(Error::InvalidParameter);
        }

        self.enqueue_command(
            CommandContext::GapSecurity(SecurityReply::Request {
                addr,
                kind: SecurityRequestKind::LinkKey,
            }),
            Command::LinkKeyRequestReply { addr, key: *key },
        )?;
        // Remember the type of the key now in use so a subsequent changed
        // combination key inherits it (Vol 4 Part E §7.7.24 note). Keep an
        // already known type when the caller passes `None`, and derive MITM
        // protection from the effective type so reusing an authenticated key
        // proves Level 3 while a weaker key clears a stale value.
        if let Some(connection) = self.gap.connection_mut_by_addr(addr) {
            if key_type.is_some() {
                connection.security.key_type = key_type;
            }
            connection.security.mitm_protected = connection.security.authenticated
                && connection
                    .security
                    .key_type
                    .is_some_and(link_key_type_is_authenticated);
        }
        Ok(())
    }

    /// Rejects the outstanding security request for `addr`.
    ///
    /// `reason` is used by the IO capability negative reply; the other negative
    /// replies carry no reason parameter. [`IoCapabilityNegativeReplyReason`]
    /// already excludes the spec-forbidden Secure Simple Pairing Not Supported
    /// by Host (0x37) (Vol 4 Part E §7.1.36). This also rejects a pairing
    /// prompt held for [`Event::PairingRequest`].
    pub fn reject_pairing(
        &mut self,
        addr: BdAddr,
        reason: IoCapabilityNegativeReplyReason,
    ) -> Result<(), Error> {
        self.require_ready()?;
        if let Some(pending) = self
            .gap
            .pending_pairing
            .iter()
            .find(|pending| pending.addr == addr)
            .copied()
        {
            self.ensure_security_reply_not_in_flight(addr, pending.kind)?;
            let command = negative_security_reply(pending.kind, addr, reason);
            self.enqueue_command(
                CommandContext::GapSecurity(SecurityReply::Pairing {
                    addr,
                    kind: pending.kind,
                }),
                command,
            )?;
            return Ok(());
        }
        let request = self
            .gap
            .pending_security
            .iter()
            .find(|pending| pending.addr == addr)
            .copied()
            .ok_or(Error::NotFound)?;

        self.ensure_security_reply_not_in_flight(addr, request.kind)?;
        let command = negative_security_reply(request.kind, addr, reason);
        self.enqueue_command(
            CommandContext::GapSecurity(SecurityReply::Request {
                addr,
                kind: request.kind,
            }),
            command,
        )?;
        Ok(())
    }

    /// Accepts a pairing request reported as [`Event::PairingRequest`].
    ///
    /// Marks the link as authorized and releases the held controller prompt, so
    /// the normal prompt sequence (IO capability, confirmation, and so on)
    /// continues. Calling this with no held prompt still authorizes the link.
    pub fn accept_pairing(&mut self, addr: BdAddr) -> Result<(), Error> {
        self.require_ready()?;
        if self
            .gap
            .pending_pairing
            .iter()
            .any(|pending| pending.addr == addr)
            && self.security_reply_pending(addr, None)
        {
            // A negative reply for the held prompt is already awaiting its
            // command status; accepting now would race it.
            return Err(Error::WouldBlock);
        }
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
            self.ensure_security_reply_not_in_flight(addr, kind)
        } else {
            // A prompt of another kind for the same peer is not an error: the
            // controller can ask a new question while an earlier answer is
            // still queued, so the requested kind simply is not pending.
            Err(Error::NotFound)
        }
    }

    /// Records a controller security prompt with its host-side reply deadline.
    ///
    /// The application must answer before the peer's LMP response timeout, so
    /// the prompt expires with the configured `security_timeout` instead of
    /// lingering for the life of the link.
    fn record_security_request(&mut self, addr: BdAddr, kind: SecurityRequestKind) {
        self.gap.push_security_request(PendingSecurityRequest {
            addr,
            kind,
            deadline: self.now.wrapping_add(self.config.security_timeout),
        });
    }

    /// Returns [`Error::WouldBlock`] when a reply for the same prompt is still
    /// queued or in flight, so a second reply cannot be sent for it.
    fn ensure_security_reply_not_in_flight(
        &self,
        addr: BdAddr,
        kind: SecurityRequestKind,
    ) -> Result<(), Error> {
        if self.security_reply_pending(addr, Some(kind)) {
            Err(Error::WouldBlock)
        } else {
            Ok(())
        }
    }

    pub(super) fn handle_link_key_request(&mut self, addr: BdAddr) {
        info!(
            "security",
            "link key requested",
            text("addr"),
            hex(&addr.octets())
        );
        self.record_security_request(addr, SecurityRequestKind::LinkKey);
        let remote_supports_ssp = self
            .gap
            .connection_by_addr(addr)
            .and_then(Connection::remote_ssp_supported);
        self.push_event(EventMeta::LinkKeyRequest {
            addr,
            remote_supports_ssp,
        });
    }

    pub(super) fn handle_pin_code_request(&mut self, addr: BdAddr) {
        // A legacy pairing starts here, so any SSP parameters left from an
        // earlier attempt on this link must not judge this pairing.
        if let Some(connection) = self.gap.connection_mut_by_addr(addr) {
            connection.clear_pairing_attempt();
        }
        self.consume_pairing_authentication_requirements(addr);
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
        self.record_security_request(addr, SecurityRequestKind::PinCode);
        self.push_event(EventMeta::PinCodeRequest { addr });
    }

    pub(super) fn handle_io_capability_request(&mut self, addr: BdAddr) {
        if let Some(reason) = self.io_capability_rejection(addr, self.config.security.io_capability)
            && self.reject_io_capability(addr, reason)
        {
            return;
        }
        if self.gate_pairing(addr, SecurityRequestKind::IoCapability) {
            return;
        }
        self.emit_io_capability_request(addr);
    }

    /// Sends `IO Capability Request Negative Reply` for `addr`, returning
    /// whether the command was queued.
    fn reject_io_capability(
        &mut self,
        addr: BdAddr,
        reason: IoCapabilityNegativeReplyReason,
    ) -> bool {
        let kind = SecurityRequestKind::IoCapability;
        if self.security_reply_pending(addr, Some(kind)) {
            // The previous reply for this prompt is still awaiting its command
            // status; do not queue a second one.
            return true;
        }
        let queued = self
            .enqueue_command(
                CommandContext::GapSecurity(SecurityReply::Request { addr, kind }),
                Command::IoCapabilityRequestNegativeReply { addr, reason },
            )
            .is_ok();
        if queued {
            // Keep the prompt retryable in case the controller rejects the
            // negative reply. A positive reply helper would have recorded it
            // already; the automatic rejection path has not.
            self.record_security_request(addr, kind);
            warn!(
                "security",
                "io capability rejected",
                text("addr"),
                hex(&addr.octets()),
                u8("reason", reason.raw())
            );
        }
        queued
    }

    /// Returns whether the local policy must decline the IO capability request
    /// for `addr`.
    ///
    /// Two conditions are checked against the peer's recorded
    /// `IO Capability Response` values:
    ///
    /// - non-bondable mode and a peer requesting dedicated/general bonding
    ///   (`0x02..=0x05`) are declined with `Pairing Not Allowed` (§4.3.1.1);
    /// - when either side requires MITM protection but the IO capabilities and
    ///   OOB data map to an unauthenticated association model, the request is
    ///   declined with `Insufficient Security` (`0x2f`) instead of pairing a key
    ///   that cannot meet the requirement (§5.2.2.6, Table 5.7).
    ///
    /// When the peer's IO capability has not been reported yet the model is
    /// unknown and the request proceeds; the key-type check in
    /// `handle_link_key_notification` still verifies the outcome.
    fn io_capability_rejection(
        &self,
        addr: BdAddr,
        local_io_capability: IoCapabilities,
    ) -> Option<IoCapabilityNegativeReplyReason> {
        let connection = self.gap.connection_by_addr(addr)?;
        let remote_requirements = connection.remote_authentication_requirements;
        if !self.config.security.bondable && remote_requirements.request_bonding() {
            return Some(IoCapabilityNegativeReplyReason::PAIRING_NOT_ALLOWED);
        }

        let local_requirements = self.authentication_requirements_for(addr);
        let local_mitm = local_requirements.require_mitm();
        let remote_mitm = remote_requirements.require_mitm();
        if !local_mitm && !remote_mitm {
            return None;
        }
        // Use the same filtered OOB value that will be reported on the wire
        // (Vol 2 Part C §4.2.7.1 Table 4.24).
        let local_oob_data = self.reported_oob_data_present_for(addr) != OobDataPresent::NONE;
        match self.expected_association_model(
            addr,
            local_io_capability,
            local_oob_data,
            local_requirements,
        ) {
            Some(model) if !model.is_authenticated() => {
                Some(IoCapabilityNegativeReplyReason::INSUFFICIENT_SECURITY)
            }
            _ => None,
        }
    }

    /// Returns the association model implied by both sides' recorded SSP
    /// parameters, if it can be determined.
    ///
    /// `local_oob_data` and `local_requirements` are the values advertised for
    /// this pairing attempt, not the configured defaults.
    fn expected_association_model(
        &self,
        addr: BdAddr,
        local_io_capability: IoCapabilities,
        local_oob_data: bool,
        local_requirements: AuthenticationRequirements,
    ) -> Option<AssociationModel> {
        let connection = self.gap.connection_by_addr(addr)?;
        association_model(
            local_io_capability,
            local_oob_data,
            local_requirements,
            connection
                .remote_io_capability
                .and_then(IoCapabilities::from_hci),
            connection.remote_oob_data_present,
            connection.remote_authentication_requirements,
        )
    }

    fn emit_io_capability_request(&mut self, addr: BdAddr) {
        if self.config.security.auto_reply_io_capability {
            let capability = self.config.security.io_capability;
            if let Some(reason) = self.io_capability_rejection(addr, capability)
                && self.reject_io_capability(addr, reason)
            {
                return;
            }
            let kind = SecurityRequestKind::IoCapability;
            if self.security_reply_pending(addr, Some(kind)) {
                return;
            }
            let authentication_requirements = self.authentication_requirements_for(addr);
            let oob_data_present = self.reported_oob_data_present_for(addr);
            let command = Command::IoCapabilityRequestReply {
                addr,
                io_capability: capability,
                oob_data_present,
                authentication_requirements,
            };
            if self
                .enqueue_command(
                    CommandContext::GapSecurity(SecurityReply::Request { addr, kind }),
                    command,
                )
                .is_ok()
            {
                // Keep the reply retryable until the controller confirms it.
                // The pairing override is consumed on success, not here.
                self.record_security_request(addr, kind);
                if let Some(connection) = self.gap.connection_mut_by_addr(addr) {
                    connection.local_io_capability = Some(capability);
                    connection.local_authentication_requirements =
                        Some(authentication_requirements);
                    connection.local_oob_data_present = Some(oob_data_present);
                }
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

        self.record_security_request(addr, SecurityRequestKind::IoCapability);
        self.push_event(EventMeta::IoCapabilityRequest { addr });
    }

    /// Returns the authentication requirements to report for `addr`,
    /// preferring a pending §7.7.23 MITM override.
    ///
    /// In non-bondable mode the dedicated/general bonding bits are cleared so
    /// the local host never requests a bond it would then have to decline
    /// (Vol 3 Part C §4.3.1.1).
    fn authentication_requirements_for(&self, addr: BdAddr) -> AuthenticationRequirements {
        let requirements = match self.pairing_authentication_requirements {
            Some((pending, requirements)) if pending == addr => requirements,
            _ => self.config.security.authentication_requirements,
        };
        if self.config.security.bondable {
            requirements
        } else {
            requirements.without_bonding()
        }
    }

    /// Clears the pending MITM override once it has been reported.
    pub(super) fn consume_pairing_authentication_requirements(&mut self, addr: BdAddr) {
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
        authentication_requirements: AuthenticationRequirements,
    ) {
        // Vol 4 Part E §7.7.41 defines only 0x00-0x03 for BR/EDR. Do not let a
        // reserved peer value select an undefined association model; record the
        // conservative capability instead.
        let io_capability = if event::is_known_io_capability(io_capability) {
            io_capability
        } else {
            IoCapabilities::NoInputNoOutput.to_hci()
        };
        // Only 0x01 is defined as OOB authentication data present for BR/EDR
        // in §7.7.41; all other values are reserved and treated as not present.
        let remote_oob_data_present = oob_data_present == 0x01;
        if let Some(connection) = self.gap.connection_mut_by_addr(addr) {
            connection.remote_io_capability = Some(io_capability);
            connection.remote_oob_data_present = remote_oob_data_present;
            connection.remote_authentication_requirements = authentication_requirements;
        }
    }

    pub(super) fn handle_user_confirmation_request(&mut self, addr: BdAddr, numeric_value: u32) {
        self.record_security_request(addr, SecurityRequestKind::UserConfirmation);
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
        self.record_security_request(addr, SecurityRequestKind::UserPasskey);
        self.push_event(EventMeta::UserPasskeyRequest { addr });
    }

    pub(super) fn handle_remote_oob_data_request(&mut self, addr: BdAddr) {
        if let Some(entry) = self.config.security.oob_data_for(addr) {
            match self.remote_oob_reply_command(addr, entry.p192(), entry.p256()) {
                Some(command) => {
                    info!(
                        "security",
                        "remote oob reply",
                        text("addr"),
                        hex(&addr.octets())
                    );
                    let _ = self.enqueue_command(
                        CommandContext::GapSecurity(SecurityReply::Untracked),
                        command,
                    );
                }
                None => {
                    // Only P-256 values are configured. Without Secure
                    // Connections they cannot be used, and the legacy command
                    // cannot carry them.
                    warn!(
                        "security",
                        "remote oob request has no usable data",
                        text("addr"),
                        hex(&addr.octets())
                    );
                    let _ = self.enqueue_command(
                        CommandContext::GapSecurity(SecurityReply::Untracked),
                        Command::RemoteOobDataRequestNegativeReply(addr),
                    );
                }
            }
            return;
        }

        // No static entry. When the host advertised OOB data for this peer,
        // let the application supply the values at request time; otherwise the
        // controller should not have asked, so reject the request.
        let advertised = self.reported_oob_data_present_for(addr);
        if advertised != OobDataPresent::NONE {
            self.record_security_request(addr, SecurityRequestKind::RemoteOobData);
            self.push_event(EventMeta::RemoteOobDataRequest { addr });
            return;
        }
        let _ = self.enqueue_command(
            CommandContext::GapSecurity(SecurityReply::Untracked),
            Command::RemoteOobDataRequestNegativeReply(addr),
        );
    }

    /// Rejects an all-zero link key reported by the controller.
    ///
    /// Vol 4 Part E §7.7.24 lets the Host discard a key it cannot use. The
    /// all-zero key is never a usable secret: it is the BR/EDR PIN-pairing
    /// downgrade of CVE-2020-26555. Recording it would ask the application to
    /// persist a worthless key and could mark the link authenticated. Linux
    /// disconnects the link with `Authentication Failure` on this event
    /// (`hci_link_key_notify_evt`); mirror that so no profile can use a link
    /// the controller claims to have secured with a predictable key.
    fn reject_zero_link_key(&mut self, addr: BdAddr, key_type: LinkKeyType) {
        let handle = self
            .gap
            .connection_by_addr(addr)
            .map(|connection| connection.handle);

        if let Some(connection) = self.gap.connection_mut_by_addr(addr) {
            connection.security.bonded = false;
            connection.security.authenticated = false;
            connection.security.mitm_protected = false;
            connection.security_procedure = None;
        }

        warn!(
            "security",
            "all-zero link key rejected",
            text("addr"),
            hex(&addr.octets()),
            u8("key_type", key_type.to_hci())
        );

        self.push_event(EventMeta::LinkKeyRejected {
            handle,
            addr,
            key_type,
        });

        if let Some(handle) = handle {
            // Refuse inbound requests that were waiting for this link to become
            // secure; they cannot be satisfied on a link that is going down.
            let effects = self
                .l2cap
                .security_failed(handle, ConnectionResult::SecurityBlock);
            self.push_l2cap_effects(effects);
            let _ = self.enqueue_command(
                CommandContext::GapDisconnectRaw(handle),
                Command::Disconnect {
                    handle,
                    reason: DisconnectReason::AUTHENTICATION_FAILURE,
                },
            );
        }
    }

    pub(super) fn handle_link_key_notification(
        &mut self,
        addr: BdAddr,
        key: LinkKey,
        key_type: LinkKeyType,
    ) {
        // CVE-2020-26555: a NULL link key is never a usable secret, even when
        // the controller reports a supported key type.
        if key.is_zero() {
            self.reject_zero_link_key(addr, key_type);
            return;
        }

        let connection = self.gap.connection_by_addr(addr);
        let local_io_capability = connection
            .and_then(|connection| connection.local_io_capability)
            .unwrap_or(self.config.security.io_capability);
        let local_requirements = connection
            .and_then(|connection| connection.local_authentication_requirements)
            .unwrap_or_else(|| self.authentication_requirements_for(addr));
        let local_oob_data = connection
            .and_then(|connection| connection.local_oob_data_present)
            .map(|present| present != OobDataPresent::NONE)
            .unwrap_or_else(|| self.reported_oob_data_present_for(addr) != OobDataPresent::NONE);
        let remote_requirements = connection
            .map(|connection| connection.remote_authentication_requirements)
            .unwrap_or(AuthenticationRequirements::NONE);
        let remote_supports_ssp =
            connection.and_then(|connection| connection.remote_ssp_supported());
        let handle = connection.map(|connection| connection.handle);
        let expected = self.expected_association_model(
            addr,
            local_io_capability,
            local_oob_data,
            local_requirements,
        );
        let mitm_required = local_requirements.require_mitm() || remote_requirements.require_mitm();
        // A pairing bonds when either side's Authentication_Requirements
        // requests dedicated or general bonding (Vol 3 Part C §6.5).
        let bonded = local_requirements.request_bonding() || remote_requirements.request_bonding();

        if let Some(connection) = self.gap.connection_mut_by_addr(addr) {
            connection.security.bonded = true;
            // A `Link Key Notification` reports a key the controller derived
            // during a successful pairing/authentication, so the link is
            // authenticated regardless of the key's strength. The key type and
            // `mitm_protected` carry how strong that authentication was, which
            // is what the GAP level check consults. Keeping the two facts
            // separate is also why a responder -- which never receives
            // `Authentication Complete` (Vol 4 Part E §7.7.6) -- still records a
            // successful pairing here.
            connection.security.authenticated = true;
            // Record the key type so the GAP level check can rank the link.
            // A changed combination key keeps the type it replaces because the
            // changed key preserves that key's strength.
            if key_type != LinkKeyType::ChangedCombination {
                connection.security.key_type = Some(key_type);
            }
            // MITM protection follows the effective key type: an authenticated
            // combination key proves it, every other type does not. Deriving it
            // here also clears a stale value left by an earlier stronger key
            // (Vol 3 Part C §5.2.2.8).
            connection.security.mitm_protected = connection
                .security
                .key_type
                .is_some_and(link_key_type_is_authenticated);
        }

        // Vol 3 Part C §5.2.2.6 / Vol 4 Part E §7.1.29: a host that requested
        // MITM protection, or whose peer requested it, must verify the link key
        // type. A MITM requirement can only be met by an authenticated key,
        // even when the IO capabilities map to an unauthenticated model (that
        // case is declined on the responding side, but the initiating host only
        // learns the peer's requirements after it has replied). Otherwise the
        // model's own level is used; the effective type honours `Changed
        // Combination`, which keeps the strength of the key it replaces.
        let expected_level = if mitm_required {
            Some(SecurityLevel::Level3)
        } else {
            expected.map(AssociationModel::expected_level)
        };
        let kind = self
            .gap
            .connection_by_addr(addr)
            .and_then(|connection| connection.security.key_type);
        // The association model only exists for SSP pairing, so the SSP column
        // of Table 5.8 applies whenever a model was determined. For a legacy
        // pairing use the peer's recorded SSP capability to pick the non-SSP
        // column.
        let peer_ssp_column = if expected.is_some() {
            Some(true)
        } else {
            remote_supports_ssp
        };
        // An unreported or ambiguous key type cannot prove any level; it is
        // also not evidence of a downgrade, so only a reported type is checked.
        let mismatch = match (expected_level, kind) {
            (Some(level), Some(kind)) => !link_key_meets_level(Some(kind), level, peer_ssp_column),
            _ => false,
        };
        if mismatch {
            warn!(
                "security",
                "link key type does not meet the association model",
                text("addr"),
                hex(&addr.octets()),
                u8("key_type", key_type.to_hci()),
                bool("mitm_required", mitm_required)
            );
        }

        info!(
            "security",
            "link key stored",
            text("addr"),
            hex(&addr.octets())
        );
        let security = self
            .gap
            .connection_by_addr(addr)
            .map(|connection| connection.security)
            .unwrap_or_default();
        self.push_event(EventMeta::LinkKeyNotification {
            handle,
            addr,
            key,
            key_type,
            bonded,
            security,
        });
        self.sync_l2cap_security_by_addr(addr);
        if mismatch {
            self.push_event(EventMeta::SecurityMismatch {
                handle,
                addr,
                expected,
                key_type,
            });
        }

        // The pairing attempt is complete. Drop the SSP parameters now that
        // both `Simple Pairing Complete` and `Link Key Notification` have been
        // consumed, regardless of their order. A peer-initiated authentication
        // has no following `Authentication Complete`, so a successful key
        // notification also ends that wait.
        if let Some(connection) = self.gap.connection_mut_by_addr(addr) {
            if matches!(
                connection.security_procedure,
                Some(SecurityProcedure::AwaitPeerAuthentication { .. })
            ) {
                connection.security_procedure = None;
            }
            connection.oob_reinitiate = false;
            connection.clear_pairing_attempt();
        }
        self.consume_pairing_authentication_requirements(addr);
        if let Some(handle) = handle {
            // Responder-side pairing can complete with no `Authentication
            // Complete` event (Vol 4 Part E §7.7.6), so continue the automatic
            // encryption policy from the key notification as well.
            self.continue_auto_security(handle, Status::SUCCESS);
        }
    }

    /// Discards the per-peer OOB authentication data after a failed pairing
    /// attempt.
    ///
    /// Vol 3 Part C §5.2.2.7 requires both devices to discard the OOB
    /// authentication data when Secure Simple Pairing fails with OOB data
    /// present, and to fall back to the in-band association model. Keeping the
    /// stale C and R values would make the next attempt advertise OOB again,
    /// select the OOB association model, and fail the same way -- the deadlock
    /// the section exists to prevent. Both the per-peer entry and any global
    /// advertisement for this peer are suppressed, so the next `IO Capability
    /// Request Reply` necessarily reports OOB not present. The application
    /// observes the removal through [`Self::security_config`] and can provision
    /// fresh values with [`Self::set_oob_data`].
    fn discard_oob_data_after_pairing_failure(&mut self, addr: BdAddr) {
        let connection_local_oob = self.gap.connection_by_addr(addr).is_some_and(|connection| {
            connection
                .local_oob_data_present
                .is_some_and(|present| present != OobDataPresent::NONE)
        });
        let advertised = self.reported_oob_data_present_for(addr) != OobDataPresent::NONE;
        let removed = self.remove_oob_data(addr);
        if advertised || connection_local_oob || removed {
            warn!(
                "security",
                "oob data discarded after failed pairing",
                text("addr"),
                hex(&addr.octets())
            );
        }
    }

    pub(super) fn handle_simple_pairing_complete(&mut self, status: Status, addr: BdAddr) {
        let handle = self
            .gap
            .connection_by_addr(addr)
            .map(|connection| connection.handle);
        let (oob_in_use, local_initiated) = self
            .gap
            .connection_by_addr(addr)
            .map(|connection| {
                (
                    connection
                        .local_oob_data_present
                        .is_some_and(|present| present != OobDataPresent::NONE)
                        || connection.remote_oob_data_present
                        || self.reported_oob_data_present_for(addr) != OobDataPresent::NONE,
                    matches!(
                        connection.security_procedure,
                        Some(SecurityProcedure::Authenticate { .. })
                    ),
                )
            })
            .unwrap_or((false, false));
        if !status.is_success() {
            // Vol 3 Part C §5.2.2.7: a failed Secure Simple Pairing attempt
            // discards the OOB data that was in use, so a retry uses the
            // in-band association model instead of stale C/R values. Run this
            // before the pairing parameters are cleared so the advertised OOB
            // state is still known.
            self.discard_oob_data_after_pairing_failure(addr);
        }
        let mut changed = false;
        if let Some(connection) = self.gap.connection_mut_by_addr(addr) {
            // Vol 4 Part E §7.7.45: a successful `Simple Pairing Complete`
            // means Secure Simple Pairing succeeded on this link. Mark the link
            // authenticated here because `Authentication Complete` -- the only
            // other event that would do so -- is generated on the initiator
            // only (§7.7.6). The responder would otherwise never record a
            // successful pairing. MITM protection is left to the following
            // `Link Key Notification`, whose key type carries the strength.
            connection.security.authenticated = status.is_success();
            if !status.is_success() {
                connection.security.mitm_protected = false;
                // Vol 3 Part C §5.2.2.7: when OOB data was in use, the device
                // that initiated authentication shall re-initiate it so the
                // next attempt falls back to the in-band association model.
                // Defer the new `Authentication Requested` until the failed
                // authentication procedure completes.
                connection.oob_reinitiate = oob_in_use && local_initiated;
                // The pairing attempt failed, so no `Link Key Notification`
                // will consume its SSP parameters. Clear them now so a retry
                // is never judged against the failed attempt's capabilities or
                // requirements.
                connection.clear_pairing_attempt();
            } else {
                connection.oob_reinitiate = false;
            }
            // On success the SSP parameters are retained until the following
            // `Link Key Notification` consumes them: Vol 4 Part E §7.7.24 and
            // §7.7.45 impose no ordering between the two events, and the key
            // verification and bonding decision need the pairing attempt's
            // capabilities and requirements.
            //
            // The pairing phase is over, but an `Authentication Requested`
            // procedure is still outstanding: the controller follows this event
            // with `Authentication Complete`. Clearing it here would let a host
            // start another security procedure (typically encryption) too early;
            // some controllers then drop that command, leaving the host waiting
            // for a completion that never comes. The completion or the security
            // timeout clears the procedure instead. A procedure that only waits
            // for the peer-initiated authentication has no such completion to
            // expect, so this event ends it.
            if !matches!(
                connection.security_procedure,
                Some(SecurityProcedure::Authenticate { .. })
            ) {
                connection.security_procedure = None;
            }
            changed = true;
        }
        // The SSP phases are over, so a prompt still held for this peer was
        // never answered (or its reply was rejected) and is now stale. Drop it
        // so a later pairing starts from a clean table and a fresh prompt of
        // any kind is accepted.
        self.gap.remove_security_requests(addr);
        if !status.is_success() {
            self.consume_pairing_authentication_requirements(addr);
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
        self.push_event(EventMeta::SimplePairingComplete {
            handle,
            addr,
            status,
            security,
        });
        if changed {
            self.sync_l2cap_security_by_addr(addr);
        }
        if let Some(handle) = handle {
            // A responder never receives `Authentication Complete` (Vol 4 Part
            // E §7.7.6), so the successful pairing phase itself must advance
            // the automatic encryption policy. `continue_auto_security` waits
            // while an initiator's authentication procedure is still pending.
            self.continue_auto_security(handle, status);
        }
    }

    pub(super) fn handle_authentication_complete(&mut self, status: Status, handle: ConnHandle) {
        let addr = self
            .gap
            .connection(handle)
            .map(|connection| connection.addr)
            .unwrap_or(BdAddr::NULL);
        // An IO capability exchange was recorded for this link only when Secure
        // Simple Pairing was attempted, so a failure here may end an OOB
        // pairing attempt. Legacy authentication leaves these at their defaults.
        let (ssp_attempted, oob_in_use, local_initiated) = self
            .gap
            .connection(handle)
            .map(|connection| {
                (
                    connection.ssp_attempted(),
                    connection
                        .local_oob_data_present
                        .is_some_and(|present| present != OobDataPresent::NONE)
                        || connection.remote_oob_data_present
                        || connection.oob_reinitiate,
                    matches!(
                        connection.security_procedure,
                        Some(SecurityProcedure::Authenticate { .. })
                    ),
                )
            })
            .unwrap_or((false, false, false));
        if let Some(connection) = self.gap.connection_mut(handle) {
            connection.security.authenticated = status.is_success();
            // Derive MITM protection from the effective key type. Reusing an
            // authenticated stored key sets its type in `reply_link_key`, so
            // this preserves the MITM property across authentication; a weaker
            // key clears it.
            connection.security.mitm_protected = status.is_success()
                && connection
                    .security
                    .key_type
                    .is_some_and(link_key_type_is_authenticated);
            // Only the authentication procedure completes here. A pending
            // encryption request keeps its own deadline, so a late or lost
            // completion still surfaces through the security timeout instead of
            // silently wedging the host's security state machine.
            if matches!(
                connection.security_procedure,
                Some(
                    SecurityProcedure::Authenticate { .. }
                        | SecurityProcedure::AwaitPeerAuthentication { .. }
                )
            ) {
                connection.security_procedure = None;
            }
        }
        // Authentication ends any outstanding controller prompt for the link:
        // a prompt left over from a rejected or unanswered reply would
        // otherwise persist and be attributed to a later pairing attempt.
        if addr != BdAddr::NULL {
            self.gap.remove_security_requests(addr);
        }
        self.continue_auto_security(handle, status);
        if !status.is_success() {
            if ssp_attempted {
                // Vol 3 Part C §5.2.2.7: Secure Simple Pairing failed with OOB
                // data in use, so discard it and fall back to in-band.
                self.discard_oob_data_after_pairing_failure(addr);
            }
            if let Some(connection) = self.gap.connection_mut(handle) {
                connection.oob_reinitiate =
                    connection.oob_reinitiate || (local_initiated && oob_in_use);
                connection.clear_pairing_attempt();
            }
            if addr != BdAddr::NULL {
                self.consume_pairing_authentication_requirements(addr);
            }
            // A failed authentication is conclusive for the security procedure
            // the retained channel was waiting on.
            let effects = self
                .l2cap
                .security_failed(handle, ConnectionResult::SecurityBlock);
            self.push_l2cap_effects(effects);
        } else if let Some(connection) = self.gap.connection_mut(handle) {
            connection.oob_reinitiate = false;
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
        self.sync_l2cap_security(handle);
        if !status.is_success() {
            self.maybe_reinitiate_oob_authentication(handle);
        }
    }

    /// Starts the mandatory in-band retry after a failed OOB pairing.
    ///
    /// Vol 3 Part C §5.2.2.7: the device that originally initiated
    /// authentication re-initiates it after discarding the OOB data. The
    /// pairing attempt has already been failed and its parameters cleared, so
    /// the next attempt advertises OOB not present and uses the in-band
    /// association model.
    fn maybe_reinitiate_oob_authentication(&mut self, handle: ConnHandle) {
        let Some(connection) = self.gap.connection_mut(handle) else {
            return;
        };
        if !connection.oob_reinitiate {
            return;
        }
        connection.oob_reinitiate = false;
        if connection.disconnecting {
            return;
        }
        let now = self.now;
        if self.authenticate(now, handle).is_err() {
            debug!(
                "security",
                "oob fallback authentication not started",
                u16("handle", handle.raw())
            );
        }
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
        if status.is_success() {
            info!(
                "security",
                "link encryption changed",
                u16("handle", handle.raw()),
                bool("encrypted", security.encrypted())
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
            status,
            encryption: security.encryption,
            key_size: key_size_or_unknown(security.key_size),
            security,
        });
        self.sync_l2cap_security(handle);
        if query_key_size {
            // Append to the command queue; the scheduler keeps the single
            // in-flight slot and any security-sensitive command ahead of it. A
            // query that cannot be queued at all is reported as failed so a
            // security manager does not wait forever for a size that will
            // never arrive.
            match self.enqueue_encryption_key_size_query(handle) {
                Ok(()) | Err(Error::WouldBlock) => {}
                Err(_) => {
                    self.report_key_size_query_failure(handle, Status::MEMORY_CAPACITY_EXCEEDED)
                }
            }
        }
    }

    /// Reports a failed or unusable `Read Encryption Key Size` result.
    ///
    /// Vol 3 Part C §5.2.2.8 requires checking the key size once encryption is
    /// enabled. When the query fails or returns an unusable value the link
    /// stays encrypted with an unknown size; the failure is surfaced through
    /// `Event::EncryptionChanged` so a security manager can fail closed instead
    /// of waiting for a size that will never be reported. A query for a link
    /// whose size is already known (for example an on-demand refresh) does not
    /// discard that known value.
    pub(super) fn report_key_size_query_failure(&mut self, handle: ConnHandle, status: Status) {
        let Some(connection) = self.gap.connection(handle) else {
            return;
        };
        if !connection.security.encrypted() || connection.security.key_size != 0 {
            return;
        }
        let security = connection.security;
        warn!(
            "security",
            "encryption key size unavailable",
            u16("handle", handle.raw()),
            u8("status", status.raw())
        );
        self.push_event(EventMeta::EncryptionChanged {
            handle,
            status,
            encryption: security.encryption,
            key_size: None,
            security,
        });
    }

    /// Applies a `Read Encryption Key Size` command completion.
    pub(super) fn handle_read_encryption_key_size_complete(
        &mut self,
        expected: ConnHandle,
        params: &[u8],
    ) -> Result<(), Error> {
        let complete = match event::ReadEncryptionKeySizeComplete::parse(params) {
            Ok(complete) => complete,
            Err(_) => {
                self.report_key_size_query_failure(expected, Status::HOST_PROTOCOL_ERROR);
                return Ok(());
            }
        };
        if !complete.status.is_success() {
            debug!(
                "security",
                "read encryption key size failed",
                u16("handle", expected.raw()),
                u8("status", complete.status.raw())
            );
            self.report_key_size_query_failure(expected, complete.status);
            return Ok(());
        }
        if complete.handle != expected {
            warn!(
                "security",
                "read encryption key size handle mismatch",
                u16("expected", expected.raw()),
                u16("returned", complete.handle.raw())
            );
            self.report_key_size_query_failure(expected, Status::HOST_PROTOCOL_ERROR);
            return Ok(());
        }
        let Some(key_size) = complete.key_size else {
            warn!(
                "security",
                "read encryption key size out of range",
                u16("handle", expected.raw())
            );
            self.report_key_size_query_failure(expected, Status::HOST_PROTOCOL_ERROR);
            return Ok(());
        };
        let Some(connection) = self.gap.connection_mut(expected) else {
            return Ok(());
        };
        // A completion that races a later "encryption off" must not resurrect
        // a key size on an unencrypted link.
        if !connection.security.encrypted() || connection.security.key_size == key_size {
            return Ok(());
        }
        connection.security.key_size = key_size;
        let security = connection.security;
        info!(
            "security",
            "encryption key size",
            u16("handle", expected.raw()),
            u8("key_size", key_size)
        );
        self.push_event(EventMeta::EncryptionChanged {
            handle: expected,
            status: Status::SUCCESS,
            encryption: security.encryption,
            key_size: Some(key_size),
            security,
        });
        self.sync_l2cap_security(expected);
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
                SecurityProcedure::Authenticate { .. }
                | SecurityProcedure::AwaitPeerAuthentication { .. } => {
                    self.emit_authentication_result(handle, Status::HOST_TIMEOUT);
                }
                SecurityProcedure::Encrypt { .. } => {
                    self.emit_encryption_state(handle, Status::HOST_TIMEOUT)
                }
            }
        }
    }

    pub(super) fn clear_security_procedure(&mut self, handle: ConnHandle) {
        if let Some(connection) = self.gap.connection_mut(handle) {
            connection.security_procedure = None;
        }
    }

    /// Clears the pending state a security reply command answered.
    ///
    /// Called only after the controller confirms the reply, so a rejected or
    /// dropped command leaves the prompt pending for a retry.
    pub(super) fn clear_security_reply(&mut self, reply: SecurityReply) {
        match reply {
            SecurityReply::Request { addr, kind } => {
                let _ = self.gap.take_security_request(addr, kind);
                if kind == SecurityRequestKind::IoCapability {
                    // The reply reached the controller, so the one-shot MITM
                    // override has now been reported.
                    self.consume_pairing_authentication_requirements(addr);
                }
            }
            SecurityReply::Pairing { addr, .. } => {
                let _ = self.gap.take_pending_pairing(addr);
            }
            SecurityReply::Untracked => {}
        }
    }

    /// Reports a security reply the controller rejected, or that was dropped
    /// before it could reach the controller.
    ///
    /// The pending request is deliberately kept when it still exists so the
    /// application can answer the outstanding controller prompt again. The
    /// event is still emitted when the prompt disappeared (for example because
    /// the link was torn down): the reply was accepted by the API and queued,
    /// so the application is owed the failure outcome. Prompt expiry emits the
    /// same failure itself only when no reply command is outstanding, so the
    /// outcome is reported exactly once.
    pub(super) fn fail_security_reply(&mut self, reply: SecurityReply, status: Status) {
        let (addr, kind, prompt_available) = match reply {
            SecurityReply::Request { addr, kind } => {
                (addr, kind, self.gap.security_request(addr, kind).is_some())
            }
            SecurityReply::Pairing { addr, kind } => (
                addr,
                kind,
                self.gap
                    .pending_pairing
                    .iter()
                    .any(|pending| pending.addr == addr),
            ),
            SecurityReply::Untracked => {
                warn!(
                    "security",
                    "security reply failed",
                    u8("status", status.raw())
                );
                return;
            }
        };
        warn!(
            "security",
            "security reply failed",
            text("addr"),
            hex(&addr.octets()),
            u8("kind", security_request_kind_code(kind)),
            u8("status", status.raw())
        );
        self.push_event(EventMeta::SecurityReplyFailed {
            addr,
            kind,
            status,
            prompt_available,
        });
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
            connection.clear_pairing_attempt();
        }
        if !status.is_success() {
            if addr != BdAddr::NULL {
                self.consume_pairing_authentication_requirements(addr);
            }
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
        self.sync_l2cap_security(handle);
        if !status.is_success() {
            self.maybe_reinitiate_oob_authentication(handle);
        }
    }

    pub(super) fn emit_encryption_state(&mut self, handle: ConnHandle, status: Status) {
        if let Some(connection) = self.gap.connection(handle) {
            let security = connection.security;
            self.push_event(EventMeta::EncryptionChanged {
                handle,
                status,
                encryption: security.encryption,
                key_size: key_size_or_unknown(security.key_size),
                security,
            });
        }
    }

    /// Gives L2CAP the link's security state and releases the requests it held.
    ///
    /// Call this after the event that reports the new state: a profile facade
    /// judges the released `L2capChannelRequest` by the state it was told last.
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

/// A compact logging code for a security request kind.
const fn security_request_kind_code(kind: SecurityRequestKind) -> u8 {
    match kind {
        SecurityRequestKind::LinkKey => 0,
        SecurityRequestKind::PinCode => 1,
        SecurityRequestKind::IoCapability => 2,
        SecurityRequestKind::UserConfirmation => 3,
        SecurityRequestKind::UserPasskey => 4,
        SecurityRequestKind::RemoteOobData => 5,
    }
}

/// Builds the negative reply that aborts the controller prompt of `kind`.
fn negative_security_reply(
    kind: SecurityRequestKind,
    addr: BdAddr,
    reason: IoCapabilityNegativeReplyReason,
) -> Command {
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
        SecurityRequestKind::RemoteOobData => Command::RemoteOobDataRequestNegativeReply(addr),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gap::OobData;

    fn link_handle() -> ConnHandle {
        ConnHandle::new(1).expect("valid handle")
    }

    fn link_addr() -> BdAddr {
        BdAddr::new([0x01, 0x02, 0x03, 0x04, 0x05, 0x06])
    }

    /// Builds a host with a single established connection whose outstanding
    /// security procedure is `procedure`.
    fn host_with_procedure(procedure: Option<SecurityProcedure>) -> Host {
        host_with(HostConfig::default(), procedure)
    }

    /// Builds a host with `config` and a single established connection whose
    /// outstanding security procedure is `procedure`.
    fn host_with(config: HostConfig, procedure: Option<SecurityProcedure>) -> Host {
        let mut host = Host::new(config);
        assert!(
            host.gap
                .insert_connection(Connection {
                    handle: link_handle(),
                    addr: link_addr(),
                    role: Role::Central,
                    encryption_enabled: false,
                    security: SecurityState::NONE,
                    security_procedure: procedure,
                    pairing_authorized: false,
                    local_io_capability: None,
                    local_authentication_requirements: None,
                    local_oob_data_present: None,
                    remote_io_capability: None,
                    remote_oob_data_present: false,
                    remote_authentication_requirements: AuthenticationRequirements::NONE,
                    oob_reinitiate: false,
                    features: None,
                    extended_features: [None; MAX_FEATURE_PAGE as usize + 1],
                    max_feature_page: 0,
                    version: None,
                    link_info: None,
                    disconnecting: false,
                    disconnect_deadline: None,
                    outstanding_acl: 0,
                    host_completions: 0,
                    link_supervision_timeout: None,
                })
                .is_some()
        );
        host
    }

    /// Builds an initialized host with a single established connection, so the
    /// reply helpers (which require initialization) can be exercised.
    fn ready_host_with(config: HostConfig) -> Host {
        let mut host = host_with(config, None);
        host.init = InitState::Complete;
        host.hci.command_credits = 1;
        host
    }

    fn link_key_request(host: &mut Host) {
        host.handle_link_key_request(link_addr());
        assert_eq!(
            host.poll_event(),
            Some(Event::LinkKeyRequest {
                addr: link_addr(),
                remote_supports_ssp: None,
            })
        );
    }

    fn assert_encryption_event(host: &mut Host) {
        assert!(matches!(
            host.poll_event(),
            Some(Event::EncryptionChanged {
                handle,
                status: Status::SUCCESS,
                encryption: EncryptionEnabled::OnAesCcm,
                key_size: Some(16),
                ..
            }) if handle == link_handle()
        ));
    }

    #[test]
    fn failed_security_reply_is_reported_and_can_be_retried() {
        let mut host = ready_host_with(HostConfig::default());
        link_key_request(&mut host);
        let key = LinkKey::new([0x5a; 16]);

        host.reply_link_key(link_addr(), &key, None).unwrap();
        // A second reply while the first is awaiting command status is refused
        // instead of being queued twice.
        assert_eq!(
            host.reply_link_key(link_addr(), &key, None),
            Err(Error::WouldBlock)
        );

        let command = host.poll_command().expect("link key reply");
        host.handle_command_status(Status::COMMAND_DISALLOWED, 1, command.opcode())
            .unwrap();

        assert_eq!(
            host.poll_event(),
            Some(Event::SecurityReplyFailed {
                addr: link_addr(),
                kind: SecurityRequestKind::LinkKey,
                status: Status::COMMAND_DISALLOWED,
                prompt_available: true,
            })
        );
        // The controller rejected the command, so the prompt is still around
        // and the application can answer it again.
        assert!(
            host.gap
                .security_request(link_addr(), SecurityRequestKind::LinkKey)
                .is_some()
        );
        host.reply_link_key(link_addr(), &key, None).unwrap();
        assert!(host.poll_command().is_some());
    }

    #[test]
    fn successful_security_reply_clears_the_request() {
        let mut host = ready_host_with(HostConfig::default());
        link_key_request(&mut host);
        let key = LinkKey::new([0x5a; 16]);

        host.reply_link_key(link_addr(), &key, None).unwrap();
        let command = host.poll_command().expect("link key reply");
        host.handle_command_status(Status::SUCCESS, 1, command.opcode())
            .unwrap();

        assert!(
            host.gap
                .security_request(link_addr(), SecurityRequestKind::LinkKey)
                .is_none()
        );
        assert_eq!(host.poll_event(), None);
        assert_eq!(
            host.reply_link_key(link_addr(), &key, None),
            Err(Error::NotFound)
        );
    }

    #[test]
    fn timed_out_security_reply_keeps_the_request_and_reports_it() {
        let mut host = ready_host_with(HostConfig::default());
        link_key_request(&mut host);
        let key = LinkKey::new([0x5a; 16]);

        host.reply_link_key(link_addr(), &key, None).unwrap();
        let command = host.poll_command().expect("link key reply");
        let deadline = host.next_deadline().expect("command deadline");
        host.handle_timeout(deadline);

        assert_eq!(
            host.poll_event(),
            Some(Event::SecurityReplyFailed {
                addr: link_addr(),
                kind: SecurityRequestKind::LinkKey,
                status: Status::HOST_TIMEOUT,
                prompt_available: true,
            })
        );
        assert!(
            host.gap
                .security_request(link_addr(), SecurityRequestKind::LinkKey)
                .is_some()
        );
        let _ = command;
    }

    #[test]
    fn expired_security_prompt_is_dropped_and_does_not_block_a_new_prompt() {
        let config = HostConfig {
            security_timeout: Duration::from_millis(1_000),
            ..HostConfig::default()
        };
        let mut host = ready_host_with(config);
        link_key_request(&mut host);

        // The unanswered prompt is the only active deadline, so the host asks
        // its caller to come back at the security timeout.
        assert_eq!(host.next_deadline(), Some(Instant::from_micros(1_000_000)));

        let expired = Instant::from_micros(1_000_001);
        host.handle_timeout(expired);
        assert!(
            host.gap
                .security_request(link_addr(), SecurityRequestKind::LinkKey)
                .is_none()
        );
        assert_eq!(
            host.poll_event(),
            Some(Event::SecurityReplyFailed {
                addr: link_addr(),
                kind: SecurityRequestKind::LinkKey,
                status: Status::HOST_TIMEOUT,
                prompt_available: false,
            })
        );
        assert_eq!(host.next_deadline(), None);

        // A fresh prompt of any kind is accepted and answered once the stale
        // one has expired.
        host.handle_user_passkey_request(link_addr());
        assert_eq!(
            host.poll_event(),
            Some(Event::UserPasskeyRequest { addr: link_addr() })
        );
        host.reply_passkey(link_addr(), Passkey::new(42).unwrap())
            .unwrap();
        assert_eq!(
            host.poll_command().expect("passkey reply").opcode(),
            bt_core::hci::codes::op::USER_PASSKEY_REQUEST_REPLY
        );
    }

    #[test]
    fn pending_prompt_of_another_kind_is_not_an_unexpected_event() {
        let mut host = ready_host_with(HostConfig::default());
        link_key_request(&mut host);

        // No passkey prompt is pending; only the link-key prompt is. An
        // answer for the wrong kind reports that the prompt is missing instead
        // of refusing it as an unexpected event forever.
        assert_eq!(
            host.reply_passkey(link_addr(), Passkey::new(42).unwrap()),
            Err(Error::NotFound)
        );

        // The link-key prompt itself is still answerable.
        let key = LinkKey::new([0x5a; 16]);
        host.reply_link_key(link_addr(), &key, None).unwrap();
    }

    #[test]
    fn simple_pairing_complete_is_reported_distinctly_from_authentication_complete() {
        let mut host = ready_host_with(HostConfig::default());
        host.handle_simple_pairing_complete(Status::SUCCESS, link_addr());
        host.handle_authentication_complete(Status::SUCCESS, link_handle());

        assert!(matches!(
            host.poll_event(),
            Some(Event::SimplePairingComplete {
                handle: Some(handle),
                status: Status::SUCCESS,
                ..
            }) if handle == link_handle()
        ));
        assert!(matches!(
            host.poll_event(),
            Some(Event::AuthenticationComplete {
                handle: Some(handle),
                status: Status::SUCCESS,
                ..
            }) if handle == link_handle()
        ));
        assert_eq!(host.poll_event(), None);
    }

    #[test]
    fn simple_pairing_complete_clears_pending_prompts() {
        let mut host = ready_host_with(HostConfig::default());
        link_key_request(&mut host);

        host.handle_simple_pairing_complete(Status::SUCCESS, link_addr());

        assert!(
            host.gap
                .security_request(link_addr(), SecurityRequestKind::LinkKey)
                .is_none()
        );
        let key = LinkKey::new([0x5a; 16]);
        assert_eq!(
            host.reply_link_key(link_addr(), &key, None),
            Err(Error::NotFound)
        );
    }

    #[test]
    fn authentication_complete_clears_pending_prompts() {
        let mut host = ready_host_with(HostConfig::default());
        link_key_request(&mut host);

        host.handle_authentication_complete(Status::SUCCESS, link_handle());

        assert!(
            host.gap
                .security_request(link_addr(), SecurityRequestKind::LinkKey)
                .is_none()
        );
        let key = LinkKey::new([0x5a; 16]);
        assert_eq!(
            host.reply_link_key(link_addr(), &key, None),
            Err(Error::NotFound)
        );
    }

    fn config_with_oob() -> HostConfig {
        HostConfig {
            security: SecurityConfig::new()
                .with_oob_data(link_addr(), p192())
                .unwrap(),
            ..HostConfig::default()
        }
    }

    #[test]
    fn failed_simple_pairing_discards_peer_oob_data() {
        let mut host = ready_host_with(config_with_oob());
        assert!(host.security_config().oob_data_for(link_addr()).is_some());

        host.handle_simple_pairing_complete(Status::AUTHENTICATION_FAILURE, link_addr());

        // Vol 3 Part C §5.2.2.7: a failed Secure Simple Pairing attempt discards
        // the OOB data so a retry uses the in-band association model.
        assert!(host.security_config().oob_data_for(link_addr()).is_none());
    }

    #[test]
    fn simple_pairing_complete_retains_peer_ssp_parameters_on_success() {
        let mut host = ready_host_with(HostConfig::default());
        host.handle_io_capability_response(
            link_addr(),
            IoCapabilities::DisplayOnly.to_hci(),
            0,
            AuthenticationRequirements::NONE,
        );
        assert!(
            host.gap
                .connection_by_addr(link_addr())
                .unwrap()
                .remote_io_capability
                .is_some()
        );

        host.handle_simple_pairing_complete(Status::SUCCESS, link_addr());

        // Vol 4 Part E §7.7.24 and §7.7.45 impose no ordering between `Simple
        // Pairing Complete` and `Link Key Notification`, so the pairing
        // parameters must survive until the notification consumes them.
        let connection = host.gap.connection_by_addr(link_addr()).unwrap();
        assert!(connection.remote_io_capability.is_some());
        assert_eq!(
            connection.remote_authentication_requirements,
            AuthenticationRequirements::NONE
        );
    }

    #[test]
    fn failed_simple_pairing_complete_clears_peer_ssp_parameters() {
        let mut host = ready_host_with(HostConfig::default());
        host.handle_io_capability_response(
            link_addr(),
            IoCapabilities::DisplayOnly.to_hci(),
            0,
            AuthenticationRequirements::NONE,
        );

        host.handle_simple_pairing_complete(Status::AUTHENTICATION_FAILURE, link_addr());

        let connection = host.gap.connection_by_addr(link_addr()).unwrap();
        assert_eq!(connection.local_io_capability, None);
        assert_eq!(connection.remote_io_capability, None);
        assert!(!connection.remote_oob_data_present);
        assert_eq!(
            connection.remote_authentication_requirements,
            AuthenticationRequirements::NONE
        );
    }

    #[test]
    fn successful_simple_pairing_keeps_peer_oob_data() {
        let mut host = ready_host_with(config_with_oob());

        host.handle_simple_pairing_complete(Status::SUCCESS, link_addr());

        assert!(host.security_config().oob_data_for(link_addr()).is_some());
    }

    #[test]
    fn failed_authentication_discards_peer_oob_data_when_ssp_was_attempted() {
        let mut host = ready_host_with(config_with_oob());
        host.handle_io_capability_response(
            link_addr(),
            IoCapabilities::DisplayOnly.to_hci(),
            0,
            AuthenticationRequirements::NONE,
        );

        host.handle_authentication_complete(Status::AUTHENTICATION_FAILURE, link_handle());

        assert!(host.security_config().oob_data_for(link_addr()).is_none());
    }

    #[test]
    fn failed_legacy_authentication_keeps_peer_oob_data() {
        let mut host = ready_host_with(config_with_oob());

        // No IO capability exchange was recorded, so this was legacy
        // authentication and no OOB data was in use.
        host.handle_authentication_complete(Status::AUTHENTICATION_FAILURE, link_handle());

        assert!(host.security_config().oob_data_for(link_addr()).is_some());
    }

    #[test]
    fn runtime_oob_data_can_be_provisioned_and_removed() {
        let mut host = ready_host_with(HostConfig::default());
        assert!(host.security_config().oob_data_for(link_addr()).is_none());

        host.set_oob_data(crate::gap::PeerOobData::new(link_addr(), p192()))
            .unwrap();
        assert_eq!(
            host.security_config().oob_data_for(link_addr()),
            Some(crate::gap::PeerOobData::new(link_addr(), p192()))
        );

        assert!(host.remove_oob_data(link_addr()));
        assert!(!host.remove_oob_data(link_addr()));
        assert!(host.security_config().oob_data_for(link_addr()).is_none());
    }

    #[test]
    fn removing_dynamic_oob_data_suppresses_advertisement() {
        let config = HostConfig {
            security: SecurityConfig::new().with_oob_data_present(OobDataPresent::P192),
            ..HostConfig::default()
        };
        let mut host = ready_host_with(config);
        host.hci.secure_connections_host_support = false;
        assert_eq!(
            host.reported_oob_data_present_for(link_addr()),
            OobDataPresent::P192
        );

        assert!(host.remove_oob_data(link_addr()));
        assert!(!host.remove_oob_data(link_addr()));
        assert_eq!(
            host.reported_oob_data_present_for(link_addr()),
            OobDataPresent::NONE
        );

        host.set_oob_data(crate::gap::PeerOobData::new(link_addr(), p192()))
            .unwrap();
        assert_eq!(
            host.reported_oob_data_present_for(link_addr()),
            OobDataPresent::P192
        );
    }

    #[test]
    fn fault_reports_security_replies_that_never_left_the_queue() {
        let mut host = ready_host_with(HostConfig::default());
        link_key_request(&mut host);
        let key = LinkKey::new([0x5a; 16]);

        // Queue two different replies. The first is sent and times out; the
        // second is still queued when the transport fault clears the queue.
        host.reply_link_key(link_addr(), &key, None).unwrap();
        host.handle_user_passkey_request(link_addr());
        assert_eq!(
            host.poll_event(),
            Some(Event::UserPasskeyRequest { addr: link_addr() })
        );
        host.reply_passkey(link_addr(), Passkey::new(42).unwrap())
            .unwrap();

        let command = host.poll_command().expect("first security reply");
        assert_eq!(
            command.opcode(),
            bt_core::hci::codes::op::LINK_KEY_REQUEST_REPLY
        );
        let deadline = host.next_deadline().expect("command deadline");
        host.handle_timeout(deadline);

        let mut kinds = [None; 2];
        for slot in &mut kinds {
            match host.poll_event() {
                Some(Event::SecurityReplyFailed { kind, status, .. }) => {
                    assert_eq!(status, Status::HOST_TIMEOUT);
                    *slot = Some(kind);
                }
                other => panic!("expected SecurityReplyFailed, got {other:?}"),
            }
        }
        assert_eq!(
            kinds,
            [
                Some(SecurityRequestKind::LinkKey),
                Some(SecurityRequestKind::UserPasskey)
            ]
        );
        assert!(
            host.gap
                .security_request(link_addr(), SecurityRequestKind::LinkKey)
                .is_some()
        );
        assert!(
            host.gap
                .security_request(link_addr(), SecurityRequestKind::UserPasskey)
                .is_some()
        );
    }

    #[test]
    fn disconnect_clears_pending_security_requests_and_queued_replies() {
        let mut host = ready_host_with(HostConfig::default());
        link_key_request(&mut host);
        let key = LinkKey::new([0x5a; 16]);

        // Enqueue the reply but do not send it: a disconnect must drop the
        // queued command rather than letting a stale reply reach a link that no
        // longer exists.
        host.reply_link_key(link_addr(), &key, None).unwrap();
        host.handle_disconnection_complete(
            Status::SUCCESS,
            link_handle(),
            Status::REMOTE_USER_TERMINATED_CONNECTION,
        )
        .unwrap();

        assert!(
            host.gap
                .security_request(link_addr(), SecurityRequestKind::LinkKey)
                .is_none()
        );
        assert!(host.poll_command().is_none());
        assert_eq!(
            host.reply_link_key(link_addr(), &key, None),
            Err(Error::NotFound)
        );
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
        assert!(security.encrypted());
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
        assert!(security.encrypted());
        assert_eq!(security.key_size, 16);
        assert_encryption_event(&mut host);
    }

    #[test]
    fn disallowed_authentication_waits_for_the_in_progress_result() {
        let now = Instant::from_micros(0);
        let mut host = ready_host_with(HostConfig::default());

        host.authenticate(now, link_handle()).unwrap();
        let command = host.poll_command().expect("authentication requested");
        host.handle_command_status(Status::COMMAND_DISALLOWED, 1, command.opcode())
            .unwrap();

        // The controller is already authenticating the link, so the refusal is
        // not an authentication failure and must not surface one.
        assert_eq!(host.poll_event(), None);
        assert!(matches!(
            host.gap
                .connection(link_handle())
                .expect("connection")
                .security_procedure,
            Some(SecurityProcedure::AwaitPeerAuthentication { .. })
        ));
        // Another security procedure must still wait for this one.
        assert_eq!(
            host.encrypt(now, link_handle(), true),
            Err(Error::WouldBlock)
        );

        // The peer-initiated pairing completes and drives the procedure.
        host.handle_simple_pairing_complete(Status::SUCCESS, link_addr());
        assert!(matches!(
            host.poll_event(),
            Some(Event::SimplePairingComplete {
                handle: Some(handle),
                status: Status::SUCCESS,
                ..
            }) if handle == link_handle()
        ));
        assert!(
            host.gap
                .connection(link_handle())
                .expect("connection")
                .security_procedure
                .is_none()
        );
    }

    #[test]
    fn disallowed_authentication_is_completed_by_authentication_complete() {
        let now = Instant::from_micros(0);
        let mut host = ready_host_with(HostConfig::default());

        host.authenticate(now, link_handle()).unwrap();
        let command = host.poll_command().expect("authentication requested");
        host.handle_command_status(Status::COMMAND_DISALLOWED, 1, command.opcode())
            .unwrap();
        assert_eq!(host.poll_event(), None);

        // The controller may still report the peer-initiated completion.
        host.handle_authentication_complete(Status::SUCCESS, link_handle());
        assert!(matches!(
            host.poll_event(),
            Some(Event::AuthenticationComplete {
                handle: Some(handle),
                status: Status::SUCCESS,
                ..
            }) if handle == link_handle()
        ));
        assert!(
            host.gap
                .connection(link_handle())
                .expect("connection")
                .security_procedure
                .is_none()
        );
    }

    #[test]
    fn responder_ssp_records_authentication_without_authentication_complete() {
        // A responder receives `Simple Pairing Complete` and `Link Key
        // Notification`, but never `Authentication Complete` (Vol 4 Part E
        // §7.7.6). A successful Just Works pairing must still leave the link
        // authenticated so GAP Level 2 can be met once encryption is on.
        let mut host = host_with(HostConfig::default(), None);

        host.handle_simple_pairing_complete(Status::SUCCESS, link_addr());
        host.handle_link_key_notification(
            link_addr(),
            LinkKey::new([0x11; 16]),
            LinkKeyType::UnauthenticatedCombination,
        );
        host.handle_encryption_change(
            Status::SUCCESS,
            link_handle(),
            EncryptionEnabled::OnAesCcm,
            Some(16),
        );

        let security = host.security(link_handle()).expect("security");
        assert!(security.authenticated);
        assert!(!security.mitm_protected);
        assert_eq!(
            security.key_type,
            Some(LinkKeyType::UnauthenticatedCombination)
        );
        assert!(security.meets_level(SecurityLevel::Level2));
        assert!(!security.meets_level(SecurityLevel::Level3));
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
        assert!(security.encrypted());
        assert_eq!(security.key_size, 16);
        assert_encryption_event(&mut host);
    }

    #[test]
    fn reserved_peer_io_capability_is_recorded_as_no_input_no_output() {
        // 0x04 is an LE-only KeyboardDisplay value, reserved for BR/EDR.
        let mut host = host_with(HostConfig::default(), None);
        host.handle_io_capability_response(link_addr(), 0x04, 0, AuthenticationRequirements::NONE);

        let connection = host
            .gap
            .connection_by_addr(link_addr())
            .expect("connection");
        assert_eq!(
            connection.remote_io_capability,
            Some(IoCapabilities::NoInputNoOutput.to_hci())
        );
    }

    #[test]
    fn non_bondable_mode_rejects_bonding_io_capability_requests() {
        for raw in [0x02, 0x03, 0x04, 0x05] {
            let mut config = HostConfig::default();
            config.security.bondable = false;
            let mut host = host_with(config, None);
            host.handle_io_capability_response(
                link_addr(),
                IoCapabilities::DisplayOnly.to_hci(),
                0,
                AuthenticationRequirements::from_hci(raw),
            );

            host.handle_io_capability_request(link_addr());

            match host.poll_command().expect("negative reply") {
                Command::IoCapabilityRequestNegativeReply { addr, reason } => {
                    assert_eq!(addr, link_addr());
                    assert_eq!(reason, IoCapabilityNegativeReplyReason::PAIRING_NOT_ALLOWED);
                }
                other => panic!("unexpected command: {other:?}"),
            }
            assert_eq!(host.poll_event(), None);
        }
    }

    #[test]
    fn non_bondable_mode_accepts_a_non_bonding_peer() {
        let mut config = HostConfig::default();
        config.security.bondable = false;
        let mut host = host_with(config, None);
        host.handle_io_capability_response(
            link_addr(),
            IoCapabilities::DisplayOnly.to_hci(),
            0,
            AuthenticationRequirements::NONE,
        );

        host.handle_io_capability_request(link_addr());

        assert_eq!(
            host.poll_event(),
            Some(Event::IoCapabilityRequest { addr: link_addr() })
        );
        assert!(host.poll_command().is_none());
    }

    #[test]
    fn non_bondable_mode_rejects_bonding_with_auto_reply() {
        let mut config = HostConfig::default();
        config.security.bondable = false;
        config.security.auto_reply_io_capability = true;
        let mut host = host_with(config, None);
        host.handle_io_capability_response(
            link_addr(),
            IoCapabilities::DisplayOnly.to_hci(),
            0,
            AuthenticationRequirements::DEDICATED_BONDING,
        );

        host.handle_io_capability_request(link_addr());

        assert!(matches!(
            host.poll_command(),
            Some(Command::IoCapabilityRequestNegativeReply {
                reason: IoCapabilityNegativeReplyReason::PAIRING_NOT_ALLOWED,
                ..
            })
        ));
        assert_eq!(host.poll_event(), None);
    }

    #[test]
    fn bondable_mode_accepts_bonding_io_capability_requests() {
        let mut host = host_with(HostConfig::default(), None);
        host.handle_io_capability_response(
            link_addr(),
            IoCapabilities::DisplayOnly.to_hci(),
            0,
            AuthenticationRequirements::GENERAL_BONDING,
        );

        host.handle_io_capability_request(link_addr());

        assert_eq!(
            host.poll_event(),
            Some(Event::IoCapabilityRequest { addr: link_addr() })
        );
        assert!(host.poll_command().is_none());
    }

    #[test]
    fn non_bondable_mode_does_not_request_bonding() {
        let mut config = HostConfig::default();
        config.security.bondable = false;
        config.security.authentication_requirements =
            AuthenticationRequirements::GENERAL_BONDING_MITM;
        let host = host_with(config, None);

        assert_eq!(
            host.authentication_requirements_for(link_addr()),
            AuthenticationRequirements::from_hci(0x01)
        );
    }

    #[test]
    fn io_capability_reply_uses_the_advertised_capability_for_rejection() {
        // The configured capability would yield an authenticated model, but
        // the application actually advertises NoInputNoOutput, which cannot
        // meet the peer's MITM requirement (Table 5.7).
        let mut config = HostConfig::default();
        config.security.io_capability = IoCapabilities::DisplayYesNo;
        config.security.authentication_requirements = AuthenticationRequirements::from_hci(0x01);
        let mut host = ready_host_with(config);
        host.handle_io_capability_response(
            link_addr(),
            IoCapabilities::DisplayYesNo.to_hci(),
            0,
            AuthenticationRequirements::from_hci(0x01),
        );
        host.record_security_request(link_addr(), SecurityRequestKind::IoCapability);

        host.reply_io_capability(link_addr(), IoCapabilities::NoInputNoOutput)
            .unwrap();

        match host.poll_command().expect("negative reply") {
            Command::IoCapabilityRequestNegativeReply { addr, reason } => {
                assert_eq!(addr, link_addr());
                assert_eq!(
                    reason,
                    IoCapabilityNegativeReplyReason::INSUFFICIENT_SECURITY
                );
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn link_key_mismatch_uses_the_advertised_capability() {
        // Configured KeyboardOnly with a DisplayYesNo peer expects Passkey
        // Entry, but the application advertises DisplayYesNo, which maps to
        // Numeric Comparison (both authenticated, but a distinct model).
        let mut config = HostConfig::default();
        config.security.io_capability = IoCapabilities::KeyboardOnly;
        config.security.authentication_requirements = AuthenticationRequirements::from_hci(0x01);
        let mut host = ready_host_with(config);
        host.handle_io_capability_response(
            link_addr(),
            IoCapabilities::DisplayYesNo.to_hci(),
            0,
            AuthenticationRequirements::from_hci(0x01),
        );
        host.record_security_request(link_addr(), SecurityRequestKind::IoCapability);
        host.reply_io_capability(link_addr(), IoCapabilities::DisplayYesNo)
            .unwrap();
        assert!(matches!(
            host.poll_command(),
            Some(Command::IoCapabilityRequestReply {
                io_capability: IoCapabilities::DisplayYesNo,
                ..
            })
        ));

        host.handle_link_key_notification(
            link_addr(),
            LinkKey::new([0x44; 16]),
            LinkKeyType::UnauthenticatedCombination,
        );

        assert!(matches!(
            host.poll_event(),
            Some(Event::LinkKeyNotification { .. })
        ));
        assert!(matches!(
            host.poll_event(),
            Some(Event::SecurityMismatch {
                expected: Some(AssociationModel::NumericComparison),
                ..
            })
        ));
    }

    #[test]
    fn mitm_requirement_that_the_io_capabilities_cannot_meet_is_rejected() {
        let mut config = HostConfig::default();
        config.security.io_capability = IoCapabilities::DisplayOnly;
        config.security.authentication_requirements = AuthenticationRequirements::from_hci(0x01);
        let mut host = host_with(config, None);
        // DisplayOnly + DisplayOnly only yields Numeric Comparison with
        // automatic confirmation, i.e. an unauthenticated key (Table 5.7).
        host.handle_io_capability_response(
            link_addr(),
            IoCapabilities::DisplayOnly.to_hci(),
            0,
            AuthenticationRequirements::from_hci(0x01),
        );

        host.handle_io_capability_request(link_addr());

        match host.poll_command().expect("negative reply") {
            Command::IoCapabilityRequestNegativeReply { addr, reason } => {
                assert_eq!(addr, link_addr());
                assert_eq!(
                    reason,
                    IoCapabilityNegativeReplyReason::INSUFFICIENT_SECURITY
                );
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn reject_pairing_keeps_a_permitted_io_capability_reason() {
        let mut host = ready_host_with(HostConfig::default());
        host.handle_io_capability_request(link_addr());
        assert_eq!(
            host.poll_event(),
            Some(Event::IoCapabilityRequest { addr: link_addr() })
        );

        host.reject_pairing(
            link_addr(),
            IoCapabilityNegativeReplyReason::AUTHENTICATION_FAILURE,
        )
        .unwrap();

        match host.poll_command().expect("negative reply") {
            Command::IoCapabilityRequestNegativeReply { addr, reason } => {
                assert_eq!(addr, link_addr());
                assert_eq!(
                    reason,
                    IoCapabilityNegativeReplyReason::AUTHENTICATION_FAILURE
                );
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn peer_mitm_requirement_with_an_auto_confirm_model_flags_a_weaker_key() {
        // The initiating host cannot decline after it has already sent its IO
        // capability. When the peer requires MITM but the IO pair only yields
        // automatic confirmation, an unauthenticated key must be flagged.
        let mut config = HostConfig::default();
        config.security.io_capability = IoCapabilities::DisplayOnly;
        let mut host = host_with(config, None);
        host.handle_io_capability_response(
            link_addr(),
            IoCapabilities::DisplayOnly.to_hci(),
            0,
            AuthenticationRequirements::from_hci(0x01),
        );

        host.handle_link_key_notification(
            link_addr(),
            LinkKey::new([0x33; 16]),
            LinkKeyType::UnauthenticatedCombination,
        );

        assert!(matches!(
            host.poll_event(),
            Some(Event::LinkKeyNotification { .. })
        ));
        assert!(matches!(
            host.poll_event(),
            Some(Event::SecurityMismatch {
                expected: Some(AssociationModel::NumericComparisonAutoConfirm),
                key_type: LinkKeyType::UnauthenticatedCombination,
                ..
            })
        ));
    }

    #[test]
    fn association_model_mismatch_is_reported_for_a_weaker_key() {
        let mut config = HostConfig::default();
        config.security.io_capability = IoCapabilities::KeyboardOnly;
        config.security.authentication_requirements = AuthenticationRequirements::from_hci(0x01);
        let mut host = host_with(config, None);
        // KeyboardOnly + DisplayOnly maps to Passkey Entry, which must yield
        // an authenticated key.
        host.handle_io_capability_response(
            link_addr(),
            IoCapabilities::DisplayOnly.to_hci(),
            0,
            AuthenticationRequirements::NONE,
        );

        host.handle_link_key_notification(
            link_addr(),
            LinkKey::new([0x11; 16]),
            LinkKeyType::UnauthenticatedCombination,
        );

        assert!(matches!(
            host.poll_event(),
            Some(Event::LinkKeyNotification { .. })
        ));
        assert!(matches!(
            host.poll_event(),
            Some(Event::SecurityMismatch {
                handle: Some(handle),
                addr,
                expected: Some(AssociationModel::PasskeyEntry),
                key_type: LinkKeyType::UnauthenticatedCombination,
            }) if handle == link_handle() && addr == link_addr()
        ));
        // The link is authenticated (a key was generated), but the
        // unauthenticated key type proves no MITM protection, which is what the
        // mismatch reports.
        let security = host.security(link_handle()).expect("security");
        assert!(security.authenticated);
        assert!(!security.mitm_protected);

        // A key that meets the model does not produce the notice.
        host.handle_link_key_notification(
            link_addr(),
            LinkKey::new([0x22; 16]),
            LinkKeyType::AuthenticatedCombination,
        );
        assert!(matches!(
            host.poll_event(),
            Some(Event::LinkKeyNotification { .. })
        ));
        assert_eq!(host.poll_event(), None);
    }

    #[test]
    fn link_key_notification_reports_the_bonding_requirement() {
        let mut host = ready_host_with(HostConfig::default());
        host.handle_link_key_notification(
            link_addr(),
            LinkKey::new([0x11; 16]),
            LinkKeyType::UnauthenticatedCombination,
        );
        assert!(matches!(
            host.poll_event(),
            Some(Event::LinkKeyNotification { bonded: false, .. })
        ));

        let mut config = HostConfig::default();
        config.security.authentication_requirements = AuthenticationRequirements::GENERAL_BONDING;
        let mut host = ready_host_with(config);
        host.handle_link_key_notification(
            link_addr(),
            LinkKey::new([0x22; 16]),
            LinkKeyType::UnauthenticatedCombination,
        );
        assert!(matches!(
            host.poll_event(),
            Some(Event::LinkKeyNotification { bonded: true, .. })
        ));

        let mut host = ready_host_with(HostConfig::default());
        host.handle_io_capability_response(
            link_addr(),
            IoCapabilities::DisplayYesNo.to_hci(),
            0,
            AuthenticationRequirements::DEDICATED_BONDING,
        );
        host.handle_link_key_notification(
            link_addr(),
            LinkKey::new([0x33; 16]),
            LinkKeyType::AuthenticatedCombination,
        );
        assert!(matches!(
            host.poll_event(),
            Some(Event::LinkKeyNotification { bonded: true, .. })
        ));
    }

    #[test]
    fn all_zero_link_key_is_rejected_and_the_link_is_torn_down() {
        // CVE-2020-26555: the controller can be forced to report an all-zero
        // link key. It is not a usable secret, so the host must not record a
        // bond, must not hand it to the application, and must disconnect.
        let mut host = host_with(HostConfig::default(), None);

        host.handle_link_key_notification(
            link_addr(),
            LinkKey::new([0; 16]),
            LinkKeyType::UnauthenticatedCombination,
        );

        assert_eq!(
            host.poll_event(),
            Some(Event::LinkKeyRejected {
                handle: Some(link_handle()),
                addr: link_addr(),
                key_type: LinkKeyType::UnauthenticatedCombination,
            })
        );
        // The key is not reported for persistence.
        assert_eq!(host.poll_event(), None);

        let security = host.security(link_handle()).expect("security");
        assert!(!security.bonded);
        assert!(!security.authenticated);
        assert!(!security.mitm_protected);
        assert_eq!(security.key_type, None);

        match host.poll_command().expect("disconnect") {
            Command::Disconnect { handle, reason } => {
                assert_eq!(handle, link_handle());
                assert_eq!(reason, DisconnectReason::AUTHENTICATION_FAILURE);
            }
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn a_single_non_zero_link_key_octet_is_kept() {
        // The guard rejects only the all-zero key; a weak-but-real key follows
        // the normal bond and mismatch path.
        let mut host = host_with(HostConfig::default(), None);

        let mut bytes = [0u8; 16];
        bytes[15] = 0x01;
        host.handle_link_key_notification(
            link_addr(),
            LinkKey::new(bytes),
            LinkKeyType::UnauthenticatedCombination,
        );

        assert!(matches!(
            host.poll_event(),
            Some(Event::LinkKeyNotification { .. })
        ));
        assert!(host.security(link_handle()).expect("security").bonded);
        assert_eq!(host.poll_command(), None);
    }

    #[test]
    fn reply_link_key_refuses_the_all_zero_key() {
        let mut host = ready_host_with(HostConfig::default());
        link_key_request(&mut host);

        assert_eq!(
            host.reply_link_key(link_addr(), &LinkKey::new([0; 16]), None),
            Err(Error::InvalidParameter)
        );
        // The prompt is still outstanding, so the application can reject it.
        assert_eq!(host.poll_command(), None);
        host.reject_pairing(
            link_addr(),
            IoCapabilityNegativeReplyReason::AUTHENTICATION_FAILURE,
        )
        .unwrap();
    }

    #[test]
    fn changed_combination_key_restores_the_remembered_authenticated_state() {
        // The key type is remembered per connection when the key is reported.
        // If the link has not been marked authenticated yet (for example the
        // change is reported before authentication completes), the changed key
        // must restore the authenticated/MITM state from that type.
        let mut host = host_with(HostConfig::default(), None);
        let connection = host.gap.connection_mut(link_handle()).expect("connection");
        connection.security.key_type = Some(LinkKeyType::AuthenticatedCombination);

        host.handle_link_key_notification(
            link_addr(),
            LinkKey::new([0x44; 16]),
            LinkKeyType::ChangedCombination,
        );

        assert!(matches!(
            host.poll_event(),
            Some(Event::LinkKeyNotification { .. })
        ));
        let security = host.security(link_handle()).expect("security");
        assert!(security.authenticated);
        assert!(security.mitm_protected);
        assert_eq!(
            security.key_type,
            Some(LinkKeyType::AuthenticatedCombination)
        );
    }

    #[test]
    fn changed_combination_key_inherits_a_remembered_unauthenticated_type() {
        // A changed key that replaces an unauthenticated key cannot claim MITM
        // protection, but it must not clear the link's authenticated flag:
        // that flag records the HCI authentication result, not the key type.
        let mut host = host_with(HostConfig::default(), None);
        let connection = host.gap.connection_mut(link_handle()).expect("connection");
        connection.security.authenticated = true;
        connection.security.mitm_protected = true;
        connection.security.key_type = Some(LinkKeyType::UnauthenticatedCombination);

        host.handle_link_key_notification(
            link_addr(),
            LinkKey::new([0x45; 16]),
            LinkKeyType::ChangedCombination,
        );

        let security = host.security(link_handle()).expect("security");
        assert!(security.authenticated);
        assert!(!security.mitm_protected);
        assert_eq!(
            security.key_type,
            Some(LinkKeyType::UnauthenticatedCombination)
        );
    }

    #[test]
    fn changed_combination_key_does_not_borrow_another_peer_state() {
        // Only the notification's own peer contributes the remembered type. A
        // peer with no remembered type keeps its existing state even when
        // another connection has an authenticated key type.
        let other_addr = BdAddr::new([0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f]);
        let other_handle = ConnHandle::new(2).expect("valid handle");
        let mut host = host_with(HostConfig::default(), None);
        let mut connection = *host.gap.connection(link_handle()).expect("connection");
        connection.handle = other_handle;
        connection.addr = other_addr;
        connection.security = SecurityState {
            authenticated: true,
            ..SecurityState::NONE
        };
        assert!(host.gap.insert_connection(connection).is_some());
        host.gap
            .connection_mut(link_handle())
            .expect("connection")
            .security
            .key_type = Some(LinkKeyType::AuthenticatedCombination);

        host.handle_link_key_notification(
            other_addr,
            LinkKey::new([0x46; 16]),
            LinkKeyType::ChangedCombination,
        );

        let security = host.security(other_handle).expect("security");
        assert!(security.authenticated);
        assert!(!security.mitm_protected);
        assert_eq!(security.key_type, None);
        assert_eq!(
            host.security(link_handle()).expect("security").key_type,
            Some(LinkKeyType::AuthenticatedCombination)
        );
    }

    #[test]
    fn replied_stored_key_type_is_remembered_across_a_changed_combination() {
        // Vol 4 Part E §7.7.24 makes the host responsible for remembering the
        // key type before a change. A key reused from application storage is
        // not reported again by the controller, so the type supplied with the
        // reply must be recorded on the link; a later changed-combination
        // notification then keeps it instead of forgetting the bond's strength.
        let mut host = ready_host_with(HostConfig::default());
        link_key_request(&mut host);
        let key = LinkKey::new([0x47; 16]);
        host.reply_link_key(
            link_addr(),
            &key,
            Some(LinkKeyType::AuthenticatedCombination),
        )
        .unwrap();
        assert_eq!(
            host.security(link_handle()).expect("security").key_type,
            Some(LinkKeyType::AuthenticatedCombination)
        );

        host.handle_link_key_notification(
            link_addr(),
            LinkKey::new([0x48; 16]),
            LinkKeyType::ChangedCombination,
        );

        assert_eq!(
            host.security(link_handle()).expect("security").key_type,
            Some(LinkKeyType::AuthenticatedCombination)
        );
    }

    #[test]
    fn replied_key_without_a_type_does_not_invent_one() {
        // An application that does not know the type cannot make the link
        // prove a Level 2+ requirement, and a changed combination key must not
        // conjure a type from nothing.
        let mut host = ready_host_with(HostConfig::default());
        link_key_request(&mut host);
        let key = LinkKey::new([0x49; 16]);
        host.reply_link_key(link_addr(), &key, None).unwrap();
        assert_eq!(
            host.security(link_handle()).expect("security").key_type,
            None
        );

        host.handle_link_key_notification(
            link_addr(),
            LinkKey::new([0x4a; 16]),
            LinkKeyType::ChangedCombination,
        );
        assert_eq!(
            host.security(link_handle()).expect("security").key_type,
            None
        );
    }

    fn p192() -> OobData {
        OobData::new([0x11; 16], [0x22; 16])
    }

    fn p256() -> OobData {
        OobData::new([0x33; 16], [0x44; 16])
    }

    #[test]
    fn remote_oob_extended_reply_carries_p192_and_p256_values() {
        let config = HostConfig {
            security: SecurityConfig::new()
                .with_oob_extended_data(link_addr(), p192(), p256())
                .unwrap(),
            ..HostConfig::default()
        };
        let mut host = ready_host_with(config);
        host.hci.secure_connections_host_support = true;

        host.handle_remote_oob_data_request(link_addr());
        match host.poll_command() {
            Some(Command::RemoteOobExtendedDataRequestReply {
                addr,
                c_192,
                r_192,
                c_256,
                r_256,
            }) => {
                assert_eq!(addr, link_addr());
                assert_eq!(c_192, *p192().c());
                assert_eq!(r_192, *p192().r());
                assert_eq!(c_256, *p256().c());
                assert_eq!(r_256, *p256().r());
            }
            other => panic!("expected extended OOB reply, got {other:?}"),
        }
    }

    #[test]
    fn remote_oob_fills_missing_p256_with_zeros_when_secure_connections_is_on() {
        let config = HostConfig {
            security: SecurityConfig::new()
                .with_oob_data(link_addr(), p192())
                .unwrap(),
            ..HostConfig::default()
        };
        let mut host = ready_host_with(config);
        host.hci.secure_connections_host_support = true;

        host.handle_remote_oob_data_request(link_addr());
        match host.poll_command() {
            Some(Command::RemoteOobExtendedDataRequestReply {
                addr,
                c_192,
                r_192,
                c_256,
                r_256,
            }) => {
                assert_eq!(addr, link_addr());
                assert_eq!(c_192, *p192().c());
                assert_eq!(r_192, *p192().r());
                assert_eq!(c_256, [0; 16]);
                assert_eq!(r_256, [0; 16]);
            }
            other => panic!("expected extended OOB reply, got {other:?}"),
        }
    }

    #[test]
    fn remote_oob_uses_p256_zeros_when_only_p256_data_exists() {
        let config = HostConfig {
            security: SecurityConfig::new()
                .with_p256_oob_data(link_addr(), p256())
                .unwrap(),
            ..HostConfig::default()
        };
        let mut host = ready_host_with(config);
        host.hci.secure_connections_host_support = true;

        host.handle_remote_oob_data_request(link_addr());
        match host.poll_command() {
            Some(Command::RemoteOobExtendedDataRequestReply {
                c_192,
                r_192,
                c_256,
                r_256,
                ..
            }) => {
                assert_eq!(c_192, [0; 16]);
                assert_eq!(r_192, [0; 16]);
                assert_eq!(c_256, *p256().c());
                assert_eq!(r_256, *p256().r());
            }
            other => panic!("expected extended OOB reply, got {other:?}"),
        }
    }

    #[test]
    fn remote_oob_selects_the_requested_peers_values() {
        let other_addr = BdAddr::new([0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f]);
        let other = OobData::new([0x55; 16], [0x66; 16]);
        let config = HostConfig {
            security: SecurityConfig::new()
                .with_oob_data(link_addr(), p192())
                .unwrap()
                .with_oob_data(other_addr, other)
                .unwrap(),
            ..HostConfig::default()
        };
        let mut host = ready_host_with(config);

        host.handle_remote_oob_data_request(other_addr);
        match host.poll_command() {
            Some(Command::RemoteOobDataRequestReply { addr, c, r }) => {
                assert_eq!(addr, other_addr);
                assert_eq!(c, *other.c());
                assert_eq!(r, *other.r());
            }
            other => panic!("expected legacy OOB reply, got {other:?}"),
        }
    }

    #[test]
    fn remote_oob_uses_the_legacy_reply_when_secure_connections_is_off() {
        let config = HostConfig {
            security: SecurityConfig::new()
                .with_oob_extended_data(link_addr(), p192(), p256())
                .unwrap(),
            ..HostConfig::default()
        };
        let mut host = ready_host_with(config);
        assert!(!host.hci.secure_connections_host_support);

        host.handle_remote_oob_data_request(link_addr());
        match host.poll_command() {
            Some(Command::RemoteOobDataRequestReply { c, r, .. }) => {
                assert_eq!(c, *p192().c());
                assert_eq!(r, *p192().r());
            }
            other => panic!("expected legacy OOB reply, got {other:?}"),
        }
    }

    #[test]
    fn remote_oob_rejects_a_peer_with_no_data() {
        let mut host = ready_host_with(HostConfig::default());
        host.hci.secure_connections_host_support = true;

        host.handle_remote_oob_data_request(link_addr());
        assert!(matches!(
            host.poll_command(),
            Some(Command::RemoteOobDataRequestNegativeReply(addr)) if addr == link_addr()
        ));
    }

    #[test]
    fn remote_oob_request_is_surfaced_when_advertised_without_static_data() {
        let config = HostConfig {
            security: SecurityConfig::new()
                .with_oob_data_present(bt_core::addr::OobDataPresent::P256),
            ..HostConfig::default()
        };
        let mut host = ready_host_with(config);
        host.hci.secure_connections_host_support = true;

        host.handle_remote_oob_data_request(link_addr());
        assert!(
            host.poll_command().is_none(),
            "the request must wait for the application"
        );
        assert_eq!(
            host.poll_event(),
            Some(Event::RemoteOobDataRequest { addr: link_addr() })
        );

        host.reply_oob_data(link_addr(), None, Some(p256()))
            .unwrap();
        match host.poll_command() {
            Some(Command::RemoteOobExtendedDataRequestReply {
                c_192,
                r_192,
                c_256,
                r_256,
                ..
            }) => {
                assert_eq!(c_192, [0; 16]);
                assert_eq!(r_192, [0; 16]);
                assert_eq!(c_256, *p256().c());
                assert_eq!(r_256, *p256().r());
            }
            other => panic!("expected extended OOB reply, got {other:?}"),
        }
    }

    #[test]
    fn reply_oob_data_uses_the_legacy_command_without_secure_connections() {
        let config = HostConfig {
            security: SecurityConfig::new()
                .with_oob_data_present(bt_core::addr::OobDataPresent::P192),
            ..HostConfig::default()
        };
        let mut host = ready_host_with(config);
        assert!(!host.hci.secure_connections_host_support);

        host.handle_remote_oob_data_request(link_addr());
        assert_eq!(
            host.poll_event(),
            Some(Event::RemoteOobDataRequest { addr: link_addr() })
        );
        host.reply_oob_data(link_addr(), Some(p192()), None)
            .unwrap();
        match host.poll_command() {
            Some(Command::RemoteOobDataRequestReply { c, r, .. }) => {
                assert_eq!(c, *p192().c());
                assert_eq!(r, *p192().r());
            }
            other => panic!("expected legacy OOB reply, got {other:?}"),
        }
    }

    #[test]
    fn reply_oob_data_rejects_values_the_controller_cannot_carry() {
        let config = HostConfig {
            security: SecurityConfig::new()
                .with_oob_data_present(bt_core::addr::OobDataPresent::P192),
            ..HostConfig::default()
        };
        let mut host = ready_host_with(config);
        assert!(!host.hci.secure_connections_host_support);

        host.handle_remote_oob_data_request(link_addr());
        assert_eq!(
            host.poll_event(),
            Some(Event::RemoteOobDataRequest { addr: link_addr() })
        );
        assert!(matches!(
            host.reply_oob_data(link_addr(), None, Some(p256())),
            Err(Error::InvalidParameter)
        ));
        // The pending request survives so the application can still reject it.
        host.reject_pairing(
            link_addr(),
            IoCapabilityNegativeReplyReason::PAIRING_NOT_ALLOWED,
        )
        .unwrap();
        assert!(matches!(
            host.poll_command(),
            Some(Command::RemoteOobDataRequestNegativeReply(addr)) if addr == link_addr()
        ));
    }

    fn auto_security_config(requirements: SecurityRequirements) -> HostConfig {
        HostConfig {
            security: SecurityConfig::new().with_auto_security(requirements),
            ..HostConfig::default()
        }
    }

    #[test]
    fn auto_security_is_off_by_default() {
        let mut host = ready_host_with(HostConfig::default());
        host.start_auto_security(link_handle());
        assert!(
            host.gap
                .connection(link_handle())
                .expect("connection")
                .security_procedure
                .is_none()
        );
        assert!(host.poll_command().is_none());
    }

    #[test]
    fn auto_security_starts_authentication() {
        let mut host = ready_host_with(auto_security_config(SecurityRequirements::authenticated()));
        host.start_auto_security(link_handle());
        assert!(matches!(
            host.gap
                .connection(link_handle())
                .expect("connection")
                .security_procedure,
            Some(SecurityProcedure::Authenticate { .. })
        ));
        assert!(matches!(
            host.poll_command(),
            Some(Command::AuthenticationRequested(handle)) if handle == link_handle()
        ));
    }

    #[test]
    fn auto_security_encrypts_after_authentication() {
        let mut host = ready_host_with(auto_security_config(SecurityRequirements::at_level(
            SecurityLevel::Level2,
        )));
        host.start_auto_security(link_handle());
        let command = host.poll_command().expect("authentication command");
        assert!(matches!(command, Command::AuthenticationRequested(_)));
        host.handle_command_status(Status::SUCCESS, 1, command.opcode())
            .unwrap();

        host.handle_authentication_complete(Status::SUCCESS, link_handle());
        assert!(matches!(
            host.gap
                .connection(link_handle())
                .expect("connection")
                .security_procedure,
            Some(SecurityProcedure::Encrypt { enable: true, .. })
        ));
        assert!(matches!(
            host.poll_command(),
            Some(Command::SetConnectionEncryption {
                handle,
                enable: true,
            }) if handle == link_handle()
        ));
    }

    #[test]
    fn auto_security_can_request_encryption_without_authentication() {
        let mut host = ready_host_with(auto_security_config(SecurityRequirements::encrypted()));
        host.start_auto_security(link_handle());
        assert!(matches!(
            host.gap
                .connection(link_handle())
                .expect("connection")
                .security_procedure,
            Some(SecurityProcedure::Encrypt { enable: true, .. })
        ));
        assert!(matches!(
            host.poll_command(),
            Some(Command::SetConnectionEncryption {
                handle,
                enable: true,
            }) if handle == link_handle()
        ));
    }

    #[test]
    fn mitm_override_survives_the_io_capability_reply_for_key_verification() {
        let mut host = ready_host_with(HostConfig::default());
        host.handle_io_capability_request(link_addr());
        assert_eq!(
            host.poll_event(),
            Some(Event::IoCapabilityRequest { addr: link_addr() })
        );
        host.request_mitm_protection(link_addr());
        host.reply_io_capability(link_addr(), IoCapabilities::NoInputNoOutput)
            .unwrap();
        let command = host.poll_command().expect("io capability reply");
        match command {
            Command::IoCapabilityRequestReply {
                authentication_requirements,
                ..
            } => assert!(authentication_requirements.require_mitm()),
            other => panic!("unexpected command: {other:?}"),
        }
        host.handle_command_status(Status::SUCCESS, 1, command.opcode())
            .unwrap();

        // The one-shot override has been consumed, but the host still reported
        // MITM Protection Required for this pairing and must verify the key.
        assert_eq!(host.pairing_authentication_requirements, None);
        host.handle_link_key_notification(
            link_addr(),
            LinkKey::new([0x12; 16]),
            LinkKeyType::UnauthenticatedCombination,
        );
        assert!(matches!(
            host.poll_event(),
            Some(Event::LinkKeyNotification { .. })
        ));
        assert!(matches!(
            host.poll_event(),
            Some(Event::SecurityMismatch {
                expected: None,
                key_type: LinkKeyType::UnauthenticatedCombination,
                ..
            })
        ));
    }

    #[test]
    fn link_key_request_reports_peer_ssp_support_from_features() {
        let mut page0_ssp = [0u8; 8];
        page0_ssp[7] = 0x80;
        let cases = [
            (None, None, None),
            (Some([0u8; 8]), None, Some(false)),
            (Some(page0_ssp), Some([0x01; 8]), Some(true)),
            (Some(page0_ssp), Some([0x00; 8]), Some(false)),
        ];
        for (page0, page1, expected) in cases {
            let mut host = ready_host_with(HostConfig::default());
            {
                let connection = host.gap.connection_mut(link_handle()).expect("connection");
                connection.features = page0;
                if let Some(page1) = page1 {
                    connection.extended_features[1] = Some(page1);
                    connection.max_feature_page = 1;
                }
            }
            host.handle_link_key_request(link_addr());
            assert_eq!(
                host.poll_event(),
                Some(Event::LinkKeyRequest {
                    addr: link_addr(),
                    remote_supports_ssp: expected,
                })
            );
        }
    }

    #[test]
    fn filtered_oob_data_is_used_for_association_model_checks() {
        // Secure Connections enabled with only P-192 data means OOB is not
        // advertised (Table 4.24), so the model must not be OOB.
        let config = HostConfig {
            security: SecurityConfig::new()
                .with_io_capability(IoCapabilities::DisplayOnly)
                .with_authentication_requirements(AuthenticationRequirements::from_hci(0x01))
                .with_oob_data(link_addr(), p192())
                .unwrap(),
            ..HostConfig::default()
        };
        let mut host = ready_host_with(config);
        host.hci.secure_connections_host_support = true;
        host.handle_io_capability_response(
            link_addr(),
            IoCapabilities::DisplayOnly.to_hci(),
            0,
            AuthenticationRequirements::from_hci(0x01),
        );
        host.handle_io_capability_request(link_addr());
        assert!(matches!(
            host.poll_command(),
            Some(Command::IoCapabilityRequestNegativeReply {
                reason: IoCapabilityNegativeReplyReason::INSUFFICIENT_SECURITY,
                ..
            })
        ));

        // Without a MITM requirement the same peer maps to Just Works, so an
        // unauthenticated key must not be flagged as a mismatch.
        let config = HostConfig {
            security: SecurityConfig::new()
                .with_io_capability(IoCapabilities::DisplayOnly)
                .with_auto_reply_io_capability(true)
                .with_oob_data(link_addr(), p192())
                .unwrap(),
            ..HostConfig::default()
        };
        let mut host = ready_host_with(config);
        host.hci.secure_connections_host_support = true;
        host.handle_io_capability_response(
            link_addr(),
            IoCapabilities::DisplayOnly.to_hci(),
            0,
            AuthenticationRequirements::NONE,
        );
        host.handle_io_capability_request(link_addr());
        let command = host.poll_command().expect("io capability reply");
        match command {
            Command::IoCapabilityRequestReply {
                oob_data_present, ..
            } => assert_eq!(oob_data_present, OobDataPresent::NONE),
            other => panic!("unexpected command: {other:?}"),
        }
        host.handle_command_status(Status::SUCCESS, 1, command.opcode())
            .unwrap();
        host.handle_link_key_notification(
            link_addr(),
            LinkKey::new([0x13; 16]),
            LinkKeyType::UnauthenticatedCombination,
        );
        assert!(matches!(
            host.poll_event(),
            Some(Event::LinkKeyNotification { .. })
        ));
        assert_eq!(host.poll_event(), None);
    }

    #[test]
    fn reserved_peer_oob_present_is_not_treated_as_oob_data() {
        let config = HostConfig {
            security: SecurityConfig::new()
                .with_io_capability(IoCapabilities::DisplayOnly)
                .with_authentication_requirements(AuthenticationRequirements::from_hci(0x01)),
            ..HostConfig::default()
        };
        let mut host = ready_host_with(config);
        host.handle_io_capability_response(
            link_addr(),
            IoCapabilities::DisplayOnly.to_hci(),
            0x02,
            AuthenticationRequirements::NONE,
        );
        assert!(
            !host
                .gap
                .connection_by_addr(link_addr())
                .unwrap()
                .remote_oob_data_present
        );
        host.handle_io_capability_request(link_addr());
        assert!(matches!(
            host.poll_command(),
            Some(Command::IoCapabilityRequestNegativeReply {
                reason: IoCapabilityNegativeReplyReason::INSUFFICIENT_SECURITY,
                ..
            })
        ));
    }

    #[test]
    fn reply_link_key_derives_mitm_protection_from_the_key_type() {
        let mut host = ready_host_with(HostConfig::default());
        link_key_request(&mut host);
        let key = LinkKey::new([0x14; 16]);
        host.reply_link_key(
            link_addr(),
            &key,
            Some(LinkKeyType::AuthenticatedCombination),
        )
        .unwrap();
        assert!(
            !host
                .security(link_handle())
                .expect("security")
                .mitm_protected
        );
        host.handle_authentication_complete(Status::SUCCESS, link_handle());
        let security = host.security(link_handle()).expect("security");
        assert_eq!(
            security.key_type,
            Some(LinkKeyType::AuthenticatedCombination)
        );
        assert!(security.mitm_protected);

        // A weaker stored key must clear the previous MITM property.
        let mut host = ready_host_with(HostConfig::default());
        {
            let connection = host.gap.connection_mut(link_handle()).expect("connection");
            connection.security.authenticated = true;
            connection.security.mitm_protected = true;
            connection.security.key_type = Some(LinkKeyType::AuthenticatedCombination);
        }
        link_key_request(&mut host);
        host.reply_link_key(
            link_addr(),
            &key,
            Some(LinkKeyType::UnauthenticatedCombination),
        )
        .unwrap();
        let security = host.security(link_handle()).expect("security");
        assert_eq!(
            security.key_type,
            Some(LinkKeyType::UnauthenticatedCombination)
        );
        assert!(!security.mitm_protected);
    }

    #[test]
    fn simple_pairing_complete_before_link_key_notification_keeps_pairing_context() {
        let config = HostConfig {
            security: SecurityConfig::new()
                .with_io_capability(IoCapabilities::KeyboardOnly)
                .with_auto_reply_io_capability(true),
            ..HostConfig::default()
        };
        let mut host = ready_host_with(config);
        host.handle_io_capability_response(
            link_addr(),
            IoCapabilities::DisplayOnly.to_hci(),
            0,
            AuthenticationRequirements::DEDICATED_BONDING_MITM,
        );
        host.handle_io_capability_request(link_addr());
        let command = host.poll_command().expect("io capability reply");
        host.handle_command_status(Status::SUCCESS, 1, command.opcode())
            .unwrap();

        host.handle_simple_pairing_complete(Status::SUCCESS, link_addr());
        assert!(matches!(
            host.poll_event(),
            Some(Event::SimplePairingComplete { .. })
        ));
        host.handle_link_key_notification(
            link_addr(),
            LinkKey::new([0x15; 16]),
            LinkKeyType::UnauthenticatedCombination,
        );
        assert!(matches!(
            host.poll_event(),
            Some(Event::LinkKeyNotification { bonded: true, .. })
        ));
        assert!(matches!(
            host.poll_event(),
            Some(Event::SecurityMismatch {
                expected: Some(AssociationModel::PasskeyEntry),
                key_type: LinkKeyType::UnauthenticatedCombination,
                ..
            })
        ));
    }

    #[test]
    fn failed_oob_pairing_suppresses_advertisement_until_fresh_data() {
        let config = HostConfig {
            security: SecurityConfig::new()
                .with_oob_data_present(OobDataPresent::P192)
                .with_auto_reply_io_capability(true),
            ..HostConfig::default()
        };
        let mut host = ready_host_with(config);
        assert!(!host.hci.secure_connections_host_support);

        host.handle_simple_pairing_complete(Status::AUTHENTICATION_FAILURE, link_addr());
        host.handle_io_capability_request(link_addr());
        let command = host.poll_command().expect("io capability reply");
        match command {
            Command::IoCapabilityRequestReply {
                oob_data_present, ..
            } => assert_eq!(oob_data_present, OobDataPresent::NONE),
            other => panic!("unexpected command: {other:?}"),
        }
        host.handle_command_status(Status::SUCCESS, 1, command.opcode())
            .unwrap();

        // Fresh OOB data provisioned for the peer re-enables advertisement.
        host.set_oob_data(crate::gap::PeerOobData::new(link_addr(), p192()))
            .unwrap();
        host.handle_io_capability_request(link_addr());
        let command = host.poll_command().expect("io capability reply");
        match command {
            Command::IoCapabilityRequestReply {
                oob_data_present, ..
            } => assert_eq!(oob_data_present, OobDataPresent::P192),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn responder_simple_pairing_complete_continues_auto_security() {
        let mut host = ready_host_with(auto_security_config(SecurityRequirements::at_level(
            SecurityLevel::Level2,
        )));

        host.handle_simple_pairing_complete(Status::SUCCESS, link_addr());

        assert!(matches!(
            host.poll_event(),
            Some(Event::SimplePairingComplete {
                handle: Some(handle),
                status: Status::SUCCESS,
                ..
            }) if handle == link_handle()
        ));
        assert!(matches!(
            host.poll_command(),
            Some(Command::SetConnectionEncryption {
                handle,
                enable: true,
            }) if handle == link_handle()
        ));
    }

    #[test]
    fn responder_link_key_notification_continues_auto_security() {
        let mut host = ready_host_with(auto_security_config(SecurityRequirements::at_level(
            SecurityLevel::Level2,
        )));
        host.gap
            .connection_mut(link_handle())
            .expect("connection")
            .security_procedure = Some(SecurityProcedure::AwaitPeerAuthentication {
            deadline: Instant::from_micros(1),
        });

        let key = LinkKey::new([0x44; 16]);
        host.handle_link_key_notification(
            link_addr(),
            key,
            LinkKeyType::UnauthenticatedCombination,
        );

        assert!(matches!(
            host.poll_event(),
            Some(Event::LinkKeyNotification {
                handle: Some(handle),
                security: SecurityState {
                    authenticated: true,
                    key_type: Some(LinkKeyType::UnauthenticatedCombination),
                    ..
                },
                ..
            }) if handle == link_handle()
        ));
        assert!(matches!(
            host.poll_command(),
            Some(Command::SetConnectionEncryption {
                handle,
                enable: true,
            }) if handle == link_handle()
        ));
    }

    #[test]
    fn failed_key_size_query_reports_a_failure_event() {
        let mut host = ready_host_with(HostConfig::default());

        host.handle_encryption_change(
            Status::SUCCESS,
            link_handle(),
            EncryptionEnabled::OnE0,
            None,
        );
        assert!(matches!(
            host.poll_event(),
            Some(Event::EncryptionChanged { key_size: None, .. })
        ));
        let command = host.poll_command().expect("key size query");
        assert!(matches!(command, Command::ReadEncryptionKeySize(_)));

        host.handle_command_complete(1, command.opcode(), &[Status::INSUFFICIENT_SECURITY.raw()])
            .unwrap();
        assert!(matches!(
            host.poll_event(),
            Some(Event::EncryptionChanged {
                handle,
                status: Status::INSUFFICIENT_SECURITY,
                encryption: EncryptionEnabled::OnE0,
                key_size: None,
                ..
            }) if handle == link_handle()
        ));
        assert_eq!(host.security(link_handle()).unwrap().key_size, 0);
    }

    #[test]
    fn failed_oob_pairing_reinitiates_local_authentication_in_band() {
        let mut host = ready_host_with(config_with_oob());
        assert!(!host.hci.secure_connections_host_support);

        host.authenticate(Instant::ZERO, link_handle()).unwrap();
        let command = host.poll_command().expect("authentication requested");
        assert!(matches!(command, Command::AuthenticationRequested(_)));
        host.handle_command_status(Status::SUCCESS, 1, command.opcode())
            .unwrap();

        host.handle_io_capability_request(link_addr());
        assert_eq!(
            host.poll_event(),
            Some(Event::IoCapabilityRequest { addr: link_addr() })
        );
        host.reply_io_capability(link_addr(), IoCapabilities::DisplayOnly)
            .unwrap();
        let command = host.poll_command().expect("io capability reply");
        host.handle_command_complete(1, command.opcode(), &[Status::SUCCESS.raw()])
            .unwrap();
        assert_eq!(
            host.gap
                .connection_by_addr(link_addr())
                .unwrap()
                .local_oob_data_present,
            Some(OobDataPresent::P192)
        );

        host.handle_simple_pairing_complete(Status::AUTHENTICATION_FAILURE, link_addr());
        assert!(matches!(
            host.poll_event(),
            Some(Event::SimplePairingComplete {
                status: Status::AUTHENTICATION_FAILURE,
                ..
            })
        ));
        assert_eq!(
            host.reported_oob_data_present_for(link_addr()),
            OobDataPresent::NONE
        );

        host.handle_authentication_complete(Status::AUTHENTICATION_FAILURE, link_handle());
        assert!(matches!(
            host.poll_event(),
            Some(Event::AuthenticationComplete {
                status: Status::AUTHENTICATION_FAILURE,
                ..
            })
        ));
        assert!(matches!(
            host.poll_command(),
            Some(Command::AuthenticationRequested(handle)) if handle == link_handle()
        ));
        assert!(matches!(
            host.gap
                .connection(link_handle())
                .expect("connection")
                .security_procedure,
            Some(SecurityProcedure::Authenticate { .. })
        ));
    }
}
