//! Application-facing link-security orchestration.
//!
//! [`SecurityManager`] sequences the controller's security prompts and the GAP
//! authentication/encryption procedures that an application would otherwise
//! hand-wire. It is a bounded, sans-IO helper: it never performs I/O, reads a
//! clock, or calls into application code. The caller forwards events with
//! [`SecurityManager::handle_event`] and calls [`SecurityManager::service`]
//! from its service pass.
//!
//! The manager keeps the link key reported by the controller for the current
//! session so it can answer a repeated `Link Key Request`. Key persistence
//! remains application-owned: generated keys are reported through
//! [`SecurityNotice`]. Secret values are redacted from `Debug` output by
//! [`LinkKey`] and [`PinCode`].

use core::fmt;

use crate::collections::Deque;

use crate::addr::{BdAddr, ConnHandle, IoCapabilities, LinkKey, LinkKeyType, PinCode};
use crate::error::Error;
use crate::event::Event;
use crate::gap::SecurityRequirements;
use crate::hci::Status;
use crate::stack::Stack;
use crate::time::Instant;

/// Maximum number of security actions that can be queued at once.
const MAX_SECURITY_ACTIONS: usize = 16;

/// How far the link-security procedure has progressed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum SecurityStage {
    /// No link is connected.
    Idle,
    /// Authentication or Secure Simple Pairing is in progress.
    Authenticating,
    /// Authentication completed and encryption is being enabled.
    Encrypting,
    /// The link is authenticated (and normally encrypted); a profile may start.
    Ready,
    /// Security failed; a profile must not start on this link.
    Failed,
}

/// The replies and procedures [`SecurityManager`] applies on the application's
/// behalf.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum SecurityAction {
    /// Answer `IO Capability Request`.
    ReplyIoCapability {
        /// Remote address.
        addr: BdAddr,
        /// Local IO capability.
        capability: IoCapabilities,
    },
    /// Answer `User Confirmation Request`.
    ReplyUserConfirmation {
        /// Remote address.
        addr: BdAddr,
        /// Whether the numeric comparison is accepted.
        accept: bool,
    },
    /// Answer `Link Key Request` with a stored key.
    ReplyLinkKey {
        /// Remote address.
        addr: BdAddr,
        /// Link key reported earlier by the controller.
        key: LinkKey,
    },
    /// Answer `PIN Code Request` with the configured legacy PIN.
    ReplyPin {
        /// Remote address.
        addr: BdAddr,
        /// Legacy PIN.
        pin: PinCode,
    },
    /// Answer `User Passkey Request` with a configured passkey.
    ReplyPasskey {
        /// Remote address.
        addr: BdAddr,
        /// Passkey value.
        passkey: u32,
    },
    /// Reject the outstanding security request.
    Reject {
        /// Remote address.
        addr: BdAddr,
        /// Reason used by the negative reply.
        reason: Status,
    },
    /// Disconnect a link whose authentication failed.
    Disconnect {
        /// Connection handle.
        handle: ConnHandle,
        /// Disconnection reason.
        reason: Status,
    },
}

/// A security event the application may want to surface to the user.
///
/// The manager has already queued the configured reply; notices carry the
/// values a UI needs (a numeric comparison value or a passkey) plus the
/// progress of the authentication and encryption procedures.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SecurityNotice {
    /// The controller asked for a link key for `addr`.
    LinkKeyRequest {
        /// Remote address.
        addr: BdAddr,
    },
    /// The controller generated a link key for `addr`.
    LinkKeyGenerated {
        /// Remote address.
        addr: BdAddr,
        /// Link key type.
        key_type: LinkKeyType,
    },
    /// The controller asked for the local IO capability.
    IoCapabilityRequest {
        /// Remote address.
        addr: BdAddr,
    },
    /// Numeric comparison confirmation is required.
    UserConfirmation {
        /// Remote address.
        addr: BdAddr,
        /// Six-digit numeric value.
        numeric_value: u32,
    },
    /// A passkey must be entered for the peer.
    UserPasskeyRequest {
        /// Remote address.
        addr: BdAddr,
    },
    /// A passkey should be displayed to the user.
    UserPasskeyNotification {
        /// Remote address.
        addr: BdAddr,
        /// Passkey value.
        passkey: u32,
    },
    /// The controller asked for a legacy PIN code.
    PinCodeRequest {
        /// Remote address.
        addr: BdAddr,
    },
    /// Authentication or pairing completed.
    AuthenticationComplete {
        /// Connection handle when the link was known.
        handle: Option<ConnHandle>,
        /// Remote address.
        addr: BdAddr,
        /// Completion status.
        status: Status,
    },
    /// Link encryption changed.
    EncryptionChanged {
        /// Connection handle.
        handle: ConnHandle,
        /// Whether encryption is now enabled.
        enabled: bool,
        /// Negotiated key size in octets, or zero when unknown.
        key_size: u8,
    },
    /// An L2CAP service was blocked by its security requirements.
    SecurityRequired {
        /// Connection handle.
        handle: ConnHandle,
        /// Requested service PSM.
        psm: u16,
        /// Requirements that were not satisfied.
        requirements: SecurityRequirements,
    },
}

impl fmt::Debug for SecurityNotice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LinkKeyRequest { addr } => f
                .debug_struct("LinkKeyRequest")
                .field("addr", addr)
                .finish(),
            Self::LinkKeyGenerated { addr, key_type } => f
                .debug_struct("LinkKeyGenerated")
                .field("addr", addr)
                .field("key_type", key_type)
                .finish(),
            Self::IoCapabilityRequest { addr } => f
                .debug_struct("IoCapabilityRequest")
                .field("addr", addr)
                .finish(),
            Self::UserConfirmation {
                addr,
                numeric_value,
            } => f
                .debug_struct("UserConfirmation")
                .field("addr", addr)
                .field("numeric_value", numeric_value)
                .finish(),
            Self::UserPasskeyRequest { addr } => f
                .debug_struct("UserPasskeyRequest")
                .field("addr", addr)
                .finish(),
            Self::UserPasskeyNotification { addr, .. } => f
                .debug_struct("UserPasskeyNotification")
                .field("addr", addr)
                .field("passkey", &"***")
                .finish(),
            Self::PinCodeRequest { addr } => f
                .debug_struct("PinCodeRequest")
                .field("addr", addr)
                .finish(),
            Self::AuthenticationComplete {
                handle,
                addr,
                status,
            } => f
                .debug_struct("AuthenticationComplete")
                .field("handle", handle)
                .field("addr", addr)
                .field("status", status)
                .finish(),
            Self::EncryptionChanged {
                handle,
                enabled,
                key_size,
            } => f
                .debug_struct("EncryptionChanged")
                .field("handle", handle)
                .field("enabled", enabled)
                .field("key_size", key_size)
                .finish(),
            Self::SecurityRequired {
                handle,
                psm,
                requirements,
            } => f
                .debug_struct("SecurityRequired")
                .field("handle", handle)
                .field("psm", psm)
                .field("requirements", requirements)
                .finish(),
        }
    }
}

/// The local policy applied to incoming security requests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct SecurityPolicy {
    /// IO capability reported to the peer.
    pub io_capability: IoCapabilities,
    /// Accept numeric comparison confirmations (Just Works).
    pub accept_user_confirmation: bool,
    /// Passkey to enter for a `User Passkey Request`.
    ///
    /// `None` rejects the request, which is appropriate for a
    /// `NoInputNoOutput` device that cannot enter a passkey.
    pub passkey: Option<u32>,
    /// Legacy PIN used for `PIN Code Request`.
    pub pin: PinCode,
}

impl SecurityPolicy {
    /// Creates a `NoInputNoOutput` policy with the given legacy PIN.
    pub fn new(pin: PinCode) -> Self {
        Self {
            io_capability: IoCapabilities::NoInputNoOutput,
            accept_user_confirmation: true,
            passkey: None,
            pin,
        }
    }
}

impl Default for SecurityPolicy {
    fn default() -> Self {
        Self::new(PinCode::DEFAULT)
    }
}

/// A bounded link-security state machine.
///
/// Applications forward every core event to [`Self::handle_event`], call
/// [`Self::service`] from their service pass, and start their profile once
/// [`Self::is_ready`] returns true.
#[derive(Debug)]
pub struct SecurityManager {
    stage: SecurityStage,
    handle: Option<ConnHandle>,
    authentication_requested: bool,
    encryption_requested: bool,
    authenticated: bool,
    actions: Deque<SecurityAction, MAX_SECURITY_ACTIONS>,
    policy: SecurityPolicy,
    link_key: Option<(BdAddr, LinkKey)>,
}

impl SecurityManager {
    /// Creates an idle manager with the given legacy PIN.
    pub fn new(pin: PinCode) -> Self {
        Self::with_policy(SecurityPolicy::new(pin))
    }

    /// Creates an idle manager with an explicit policy.
    pub fn with_policy(policy: SecurityPolicy) -> Self {
        Self {
            stage: SecurityStage::Idle,
            handle: None,
            authentication_requested: false,
            encryption_requested: false,
            authenticated: false,
            actions: Deque::new(),
            policy,
            link_key: None,
        }
    }

    /// Returns the configured policy.
    pub const fn policy(&self) -> SecurityPolicy {
        self.policy
    }

    /// Replaces the policy used for subsequent requests.
    pub fn set_policy(&mut self, policy: SecurityPolicy) {
        self.policy = policy;
    }

    /// Returns the current stage.
    pub const fn stage(&self) -> SecurityStage {
        self.stage
    }

    /// Returns the connected link handle, if any.
    pub const fn handle(&self) -> Option<ConnHandle> {
        self.handle
    }

    /// Returns whether the link is authenticated and ready for a profile.
    pub const fn is_ready(&self) -> bool {
        matches!(self.stage, SecurityStage::Ready)
    }

    /// Returns whether security failed on the current link.
    pub const fn failed(&self) -> bool {
        matches!(self.stage, SecurityStage::Failed)
    }

    /// Returns the link key the manager will offer for the current session.
    pub const fn link_key(&self) -> Option<(BdAddr, LinkKey)> {
        self.link_key
    }

    /// Seeds the session link key for `addr`.
    ///
    /// A generated key reported by the controller replaces it.
    pub fn set_link_key(&mut self, addr: BdAddr, key: LinkKey) {
        self.link_key = Some((addr, key));
    }

    /// Starts authenticating a freshly connected link.
    pub fn on_connected(&mut self, handle: ConnHandle) {
        self.reset();
        self.handle = Some(handle);
        self.stage = SecurityStage::Authenticating;
    }

    /// Clears the per-link state but keeps the session link key.
    pub fn reset(&mut self) {
        self.stage = SecurityStage::Idle;
        self.handle = None;
        self.authentication_requested = false;
        self.encryption_requested = false;
        self.authenticated = false;
        self.actions.clear();
    }

    /// Handles a link-security core event and queues the configured reply.
    ///
    /// Returns a [`SecurityNotice`] for security events and `None` for unrelated
    /// events. A full action queue drops the new reply; the stack bounds the
    /// number of outstanding security requests, so this only happens when the
    /// caller does not service the manager.
    pub fn handle_event(&mut self, event: &Event<'_>) -> Option<SecurityNotice> {
        match event {
            Event::LinkKeyRequest { addr } => {
                let action = match self.link_key {
                    Some((known_addr, key)) if known_addr == *addr => {
                        SecurityAction::ReplyLinkKey { addr: *addr, key }
                    }
                    // Without a session key for this peer, reject so the
                    // controller falls back to Secure Simple Pairing.
                    _ => SecurityAction::Reject {
                        addr: *addr,
                        reason: Status::PIN_OR_KEY_MISSING,
                    },
                };
                self.queue(action);
                Some(SecurityNotice::LinkKeyRequest { addr: *addr })
            }
            Event::LinkKeyNotification {
                addr,
                key,
                key_type,
            } => {
                self.link_key = Some((*addr, *key));
                Some(SecurityNotice::LinkKeyGenerated {
                    addr: *addr,
                    key_type: *key_type,
                })
            }
            Event::IoCapabilityRequest { addr } => {
                self.queue(SecurityAction::ReplyIoCapability {
                    addr: *addr,
                    capability: self.policy.io_capability,
                });
                Some(SecurityNotice::IoCapabilityRequest { addr: *addr })
            }
            Event::UserConfirmationRequest {
                addr,
                numeric_value,
            } => {
                self.queue(SecurityAction::ReplyUserConfirmation {
                    addr: *addr,
                    accept: self.policy.accept_user_confirmation,
                });
                Some(SecurityNotice::UserConfirmation {
                    addr: *addr,
                    numeric_value: *numeric_value,
                })
            }
            Event::UserPasskeyRequest { addr } => {
                match self.policy.passkey {
                    Some(passkey) => self.queue(SecurityAction::ReplyPasskey {
                        addr: *addr,
                        passkey,
                    }),
                    None => self.queue(SecurityAction::Reject {
                        addr: *addr,
                        reason: Status::PIN_OR_KEY_MISSING,
                    }),
                }
                Some(SecurityNotice::UserPasskeyRequest { addr: *addr })
            }
            Event::UserPasskeyNotification { addr, passkey } => {
                Some(SecurityNotice::UserPasskeyNotification {
                    addr: *addr,
                    passkey: *passkey,
                })
            }
            Event::PinCodeRequest { addr } => {
                self.queue(SecurityAction::ReplyPin {
                    addr: *addr,
                    pin: self.policy.pin,
                });
                Some(SecurityNotice::PinCodeRequest { addr: *addr })
            }
            Event::AuthenticationComplete {
                handle,
                addr,
                status,
            } => {
                if let Some(handle) = *handle {
                    self.handle = Some(handle);
                }
                if status.is_success() {
                    self.authenticated = true;
                    self.authentication_requested = false;
                    self.stage = SecurityStage::Encrypting;
                } else {
                    self.authenticated = false;
                    self.stage = SecurityStage::Failed;
                    if let Some(handle) = self.handle {
                        self.queue(SecurityAction::Disconnect {
                            handle,
                            reason: Status::AUTHENTICATION_FAILURE,
                        });
                    }
                }
                Some(SecurityNotice::AuthenticationComplete {
                    handle: *handle,
                    addr: *addr,
                    status: *status,
                })
            }
            Event::EncryptionChanged {
                handle,
                enabled,
                key_size,
            } => {
                if *enabled {
                    if self.authenticated {
                        self.encryption_requested = false;
                        self.stage = SecurityStage::Ready;
                    }
                } else if self.authenticated {
                    // The peer accepted an unencrypted link. Keep going; a
                    // profile that requires encryption reports security again.
                    self.stage = SecurityStage::Ready;
                }
                Some(SecurityNotice::EncryptionChanged {
                    handle: *handle,
                    enabled: *enabled,
                    key_size: *key_size,
                })
            }
            Event::SecurityRequired {
                handle,
                psm,
                requirements,
            } => {
                self.handle = Some(*handle);
                if requirements.authentication && !self.authenticated {
                    self.stage = SecurityStage::Authenticating;
                    self.authentication_requested = false;
                } else if requirements.encryption {
                    self.stage = SecurityStage::Encrypting;
                    self.encryption_requested = false;
                }
                Some(SecurityNotice::SecurityRequired {
                    handle: *handle,
                    psm: *psm,
                    requirements: *requirements,
                })
            }
            _ => None,
        }
    }

    /// Returns the next queued action.
    ///
    /// Applications normally use [`Self::service`] instead.
    pub fn pop_action(&mut self) -> Option<SecurityAction> {
        self.actions.pop_front()
    }

    /// Puts an action back at the front of the queue after a retryable failure.
    pub fn requeue(&mut self, action: SecurityAction) {
        let _ = self.actions.push_front(action);
    }

    /// Applies queued replies and then drives authentication/encryption.
    ///
    /// Retryable failures (`WouldBlock`, `NoResources`) keep the action queued
    /// and stop for this pass; the next call retries it. Returns whether the
    /// manager issued a stack request, so adapters know to flush pending HCI
    /// commands.
    pub fn service<
        const MAX_CONNECTIONS: usize,
        const MAX_L2CAP_CHANNELS: usize,
        const ACL_MTU: usize,
        const L2CAP_MTU: usize,
        const MAX_EVENTS: usize,
        const SCO_MTU: usize,
    >(
        &mut self,
        now: Instant,
        stack: &mut Stack<
            MAX_CONNECTIONS,
            MAX_L2CAP_CHANNELS,
            ACL_MTU,
            L2CAP_MTU,
            MAX_EVENTS,
            SCO_MTU,
        >,
    ) -> bool {
        let applied = self.apply_actions(stack);
        let driven = self.drive(now, stack);
        applied || driven
    }

    fn queue(&mut self, action: SecurityAction) {
        let _ = self.actions.push_back(action);
    }

    fn apply_actions<
        const MAX_CONNECTIONS: usize,
        const MAX_L2CAP_CHANNELS: usize,
        const ACL_MTU: usize,
        const L2CAP_MTU: usize,
        const MAX_EVENTS: usize,
        const SCO_MTU: usize,
    >(
        &mut self,
        stack: &mut Stack<
            MAX_CONNECTIONS,
            MAX_L2CAP_CHANNELS,
            ACL_MTU,
            L2CAP_MTU,
            MAX_EVENTS,
            SCO_MTU,
        >,
    ) -> bool {
        let mut issued = false;
        while let Some(action) = self.actions.pop_front() {
            let result = match action {
                SecurityAction::ReplyIoCapability { addr, capability } => {
                    stack.reply_io_capability(addr, capability)
                }
                SecurityAction::ReplyUserConfirmation { addr, accept } => {
                    stack.reply_user_confirmation(addr, accept)
                }
                SecurityAction::ReplyLinkKey { addr, key } => stack.reply_link_key(addr, &key),
                SecurityAction::ReplyPin { addr, pin } => stack.reply_pin(addr, pin.as_bytes()),
                SecurityAction::ReplyPasskey { addr, passkey } => {
                    stack.reply_passkey(addr, passkey)
                }
                SecurityAction::Reject { addr, reason } => stack.reject_pairing(addr, reason),
                SecurityAction::Disconnect { handle, reason } => stack.disconnect(handle, reason),
            };
            match result {
                Ok(()) => issued = true,
                Err(error) if retryable(error) => {
                    let _ = self.actions.push_front(action);
                    break;
                }
                // The request is no longer valid (it was already answered, the
                // link is gone, and so on). Drop it and continue.
                Err(_) => {}
            }
        }
        issued
    }

    fn drive<
        const MAX_CONNECTIONS: usize,
        const MAX_L2CAP_CHANNELS: usize,
        const ACL_MTU: usize,
        const L2CAP_MTU: usize,
        const MAX_EVENTS: usize,
        const SCO_MTU: usize,
    >(
        &mut self,
        now: Instant,
        stack: &mut Stack<
            MAX_CONNECTIONS,
            MAX_L2CAP_CHANNELS,
            ACL_MTU,
            L2CAP_MTU,
            MAX_EVENTS,
            SCO_MTU,
        >,
    ) -> bool {
        let Some(handle) = self.handle else {
            return false;
        };

        match self.stage {
            SecurityStage::Authenticating if !self.authentication_requested => {
                match stack.authenticate(now, handle) {
                    Ok(()) => {
                        self.authentication_requested = true;
                        true
                    }
                    Err(error) if retryable(error) => false,
                    Err(_) => {
                        self.stage = SecurityStage::Failed;
                        false
                    }
                }
            }
            SecurityStage::Encrypting if !self.encryption_requested => {
                if stack.security(handle).is_some_and(|state| state.encrypted) {
                    self.stage = SecurityStage::Ready;
                    false
                } else {
                    match stack.encrypt(now, handle, true) {
                        Ok(()) => {
                            self.encryption_requested = true;
                            true
                        }
                        Err(error) if retryable(error) => false,
                        Err(_) => {
                            // Continue without encryption; a profile that
                            // requires it reports security again.
                            self.stage = SecurityStage::Ready;
                            false
                        }
                    }
                }
            }
            _ => false,
        }
    }
}

impl Default for SecurityManager {
    fn default() -> Self {
        Self::with_policy(SecurityPolicy::default())
    }
}

/// Returns whether a security request can be retried on a later service pass.
fn retryable(error: Error) -> bool {
    matches!(error, Error::WouldBlock | Error::NoResources)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::format;

    const PEER: BdAddr = BdAddr::new([0x99, 0x88, 0x77, 0x66, 0x55, 0x44]);

    fn handle() -> ConnHandle {
        ConnHandle::new(1).unwrap()
    }

    fn manager() -> SecurityManager {
        SecurityManager::new(PinCode::new(b"1234").unwrap())
    }

    #[test]
    fn prompts_queue_the_configured_replies() {
        let mut security = manager();

        assert_eq!(
            security.handle_event(&Event::IoCapabilityRequest { addr: PEER }),
            Some(SecurityNotice::IoCapabilityRequest { addr: PEER })
        );
        assert_eq!(
            security.pop_action(),
            Some(SecurityAction::ReplyIoCapability {
                addr: PEER,
                capability: IoCapabilities::NoInputNoOutput,
            })
        );

        security.handle_event(&Event::UserConfirmationRequest {
            addr: PEER,
            numeric_value: 123_456,
        });
        assert_eq!(
            security.pop_action(),
            Some(SecurityAction::ReplyUserConfirmation {
                addr: PEER,
                accept: true,
            })
        );

        security.handle_event(&Event::PinCodeRequest { addr: PEER });
        assert_eq!(
            security.pop_action(),
            Some(SecurityAction::ReplyPin {
                addr: PEER,
                pin: PinCode::new(b"1234").unwrap(),
            })
        );

        security.handle_event(&Event::UserPasskeyRequest { addr: PEER });
        assert_eq!(
            security.pop_action(),
            Some(SecurityAction::Reject {
                addr: PEER,
                reason: Status::PIN_OR_KEY_MISSING,
            })
        );
    }

    #[test]
    fn a_configured_passkey_is_used() {
        let mut security = manager();
        let mut policy = security.policy();
        policy.passkey = Some(42);
        security.set_policy(policy);

        security.handle_event(&Event::UserPasskeyRequest { addr: PEER });
        assert_eq!(
            security.pop_action(),
            Some(SecurityAction::ReplyPasskey {
                addr: PEER,
                passkey: 42,
            })
        );
    }

    #[test]
    fn link_key_requests_use_only_the_session_key() {
        let mut security = manager();

        security.handle_event(&Event::LinkKeyRequest { addr: PEER });
        assert_eq!(
            security.pop_action(),
            Some(SecurityAction::Reject {
                addr: PEER,
                reason: Status::PIN_OR_KEY_MISSING,
            })
        );

        let key = LinkKey::new([0x5a; 16]);
        security.handle_event(&Event::LinkKeyNotification {
            addr: PEER,
            key,
            key_type: LinkKeyType::AuthenticatedCombination,
        });
        assert_eq!(security.link_key(), Some((PEER, key)));

        security.handle_event(&Event::LinkKeyRequest { addr: PEER });
        assert_eq!(
            security.pop_action(),
            Some(SecurityAction::ReplyLinkKey { addr: PEER, key })
        );
    }

    #[test]
    fn reset_keeps_the_session_link_key() {
        let mut security = manager();
        let key = LinkKey::new([0x11; 16]);
        security.handle_event(&Event::LinkKeyNotification {
            addr: PEER,
            key,
            key_type: LinkKeyType::AuthenticatedCombination,
        });

        security.on_connected(handle());
        security.reset();
        assert_eq!(security.link_key(), Some((PEER, key)));
    }

    #[test]
    fn authentication_failure_moves_to_failed_and_queues_a_disconnect() {
        let handle = handle();
        let mut security = manager();
        security.on_connected(handle);
        assert_eq!(security.stage(), SecurityStage::Authenticating);

        let notice = security.handle_event(&Event::AuthenticationComplete {
            handle: Some(handle),
            addr: PEER,
            status: Status::SUCCESS,
        });
        assert_eq!(
            notice,
            Some(SecurityNotice::AuthenticationComplete {
                handle: Some(handle),
                addr: PEER,
                status: Status::SUCCESS,
            })
        );
        assert_eq!(security.stage(), SecurityStage::Encrypting);

        security.handle_event(&Event::EncryptionChanged {
            handle,
            enabled: true,
            key_size: 16,
        });
        assert!(security.is_ready());

        security.on_connected(handle);
        security.handle_event(&Event::AuthenticationComplete {
            handle: Some(handle),
            addr: PEER,
            status: Status::AUTHENTICATION_FAILURE,
        });
        assert!(security.failed());
        assert_eq!(
            security.pop_action(),
            Some(SecurityAction::Disconnect {
                handle,
                reason: Status::AUTHENTICATION_FAILURE,
            })
        );
    }

    #[test]
    fn unencrypted_links_still_become_ready() {
        let handle = handle();
        let mut security = manager();
        security.on_connected(handle);
        security.handle_event(&Event::AuthenticationComplete {
            handle: Some(handle),
            addr: PEER,
            status: Status::SUCCESS,
        });
        security.handle_event(&Event::EncryptionChanged {
            handle,
            enabled: false,
            key_size: 0,
        });
        assert!(security.is_ready());
    }

    #[test]
    fn security_required_restarts_an_unsatisfied_stage() {
        let handle = handle();
        let mut security = manager();
        security.on_connected(handle);

        let requirements = SecurityRequirements::encrypted();
        security.handle_event(&Event::SecurityRequired {
            handle,
            psm: 0x0019,
            requirements,
        });
        assert_eq!(security.stage(), SecurityStage::Encrypting);
    }

    #[test]
    fn passkey_notices_are_redacted_in_debug() {
        let notice = SecurityNotice::UserPasskeyNotification {
            addr: PEER,
            passkey: 987_654,
        };
        let text = format!("{notice:?}");
        assert!(!text.contains("987654"), "{text}");
        assert!(text.contains("***"), "{text}");
    }
}
