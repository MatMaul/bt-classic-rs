//! Application-facing link-security orchestration.
//!
//! [`SecurityManager`] sequences the controller's security prompts and the GAP
//! authentication/encryption procedures that an application would otherwise
//! hand-wire. It is a bounded, sans-IO helper: it never performs I/O, reads a
//! clock, or calls into application code. The caller forwards events with
//! [`SecurityManager::handle_event`] and calls [`SecurityManager::service`]
//! from its service pass. Both event handling and the manager's own state
//! transitions report through a single bounded notice queue drained with
//! [`SecurityManager::poll_notice`].
//!
//! The manager keeps a bounded per-peer store of the link keys reported by the
//! controller, together with the type from `Link Key Notification`, so it can
//! answer a repeated `Link Key Request` for any bonded peer (Vol 4 Part E
//! §7.7.23/§7.7.24, Vol 3 Part C §6.5). Key persistence remains
//! application-owned: generated keys are reported through [`SecurityNotice`]
//! and the store can be iterated with [`SecurityManager::link_keys`]. An
//! all-zero key is never stored (Vol 2 Part H §3.2.4). A `Link Key Request` is
//! answered positively only when the stored key's type proves the active
//! [`SecurityLevel`] for that peer; otherwise the manager replies negatively so
//! the controller falls back to pairing. Failed authentication is handled by
//! [`SecurityPolicy::authentication_failure`]: the manager reports it and
//! leaves the policy choice to the application, or re-initiates pairing for a
//! non-bonded link, and disconnects after three consecutive failures.
//!
//! The store retains at most [`MAX_STORED_LINK_KEYS`] peers. When it is full, a
//! key for a new peer evicts the least-recently used entry rather than
//! rejecting the new bond; an evicted bond can be re-seeded from application
//! persistence. Secret values are redacted from `Debug` output by [`LinkKey`]
//! and [`PinCode`].
//!
//! Readiness follows GAP Security Mode 4 (Vol 3 Part C §5.2.2 and Table 5.8):
//! [`SecurityManager::is_ready`] is only true once the link's authoritative
//! [`SecurityState`] proves the configured [`SecurityLevel`] **and** the most
//! recent per-service [`SecurityRequirements`]. That check covers
//! authentication, MITM protection, encryption, the reported encryption key
//! size, and the link-key type reported by the controller (Vol 3 Part C
//! §5.2.2.6, Vol 4 Part E §7.1.29). An authenticated but unencrypted link stays
//! in [`SecurityStage::Authenticated`], is not ready, and is reported through
//! [`SecurityNotice::AuthenticatedUnencrypted`] so an application cannot start
//! a profile on a plaintext link by accident.

use bt_core::collections::{Deque, Vec};

use crate::event::Event;
use crate::hci::EncryptionEnabled;
use crate::host::Host;
use crate::{
    gap::SecurityLevel, gap::SecurityRequestKind, gap::SecurityRequirements, gap::SecurityState,
    gap::link_key_meets_level, gap::link_key_type_is_authenticated,
};
use bt_core::addr::{BdAddr, ConnHandle, LinkKey, LinkKeyType, Passkey, PinCode};
use bt_core::error::Error;
use bt_core::time::{Duration, Instant};
use bt_core::{hci::DisconnectReason, hci::IoCapabilityNegativeReplyReason, hci::Status};

/// Maximum number of security actions that can be queued at once.
const MAX_SECURITY_ACTIONS: usize = 16;

/// Maximum number of security notices that can be queued at once.
///
/// The queue is bounded so a burst of controller prompts handled between
/// service passes cannot grow without limit. It is deliberately large enough
/// that draining it once per service pass does not drop notices in practice;
/// a full queue discards the newest notice.
const MAX_SECURITY_NOTICES: usize = 16;

/// Maximum number of per-peer link keys the manager retains.
///
/// Bonds outlive connections, so this is deliberately independent of the
/// host's `MAX_CONNECTIONS`. When the store is full, storing a key for a new
/// peer evicts the least-recently used non-bonded entry first (and the least
/// recently used bonded entry only when every stored key is bonded); keys can
/// be re-seeded from application persistence with
/// [`SecurityManager::store_link_key`].
pub const MAX_STORED_LINK_KEYS: usize = 8;

/// Maximum number of peers whose authentication failures are being tracked.
const MAX_AUTH_FAILURE_PEERS: usize = MAX_STORED_LINK_KEYS;

/// Consecutive authentication failures after which the link is disconnected
/// with `Authentication Failure` (Vol 3 Part C §5.2.2.1.1, §5.2.2.2.1).
const MAX_AUTH_FAILURE_ATTEMPTS: u8 = 3;

/// Waiting interval after the first authentication failure.
///
/// Vol 2 Part H §5.1 requires a waiting interval after a failed authentication
/// and an exponential increase for each subsequent failure, up to an
/// implementation-chosen maximum.
const AUTH_FAILURE_BACKOFF_BASE: Duration = Duration::from_secs(1);

/// Largest waiting interval between authentication attempts for one peer.
const AUTH_FAILURE_BACKOFF_MAX: Duration = Duration::from_secs(64);

/// Period without a new failure after which the failure record is discarded.
///
/// Vol 2 Part H §5.1: the waiting time decreases to the minimum when no new
/// failed attempts are made during a period.
const AUTH_FAILURE_IDLE_RESET: Duration = Duration::from_secs(300);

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
    /// Authentication completed but encryption is required and unavailable
    /// (the peer refused, the controller rejected the request, or the link was
    /// later found to be unencrypted). A profile must not start: call
    /// [`SecurityManager::is_authenticated_unencrypted`] to distinguish this
    /// from a failure, and retry encryption through `Event::SecurityRequired`.
    Authenticated,
    /// The link's [`SecurityState`] proves the configured [`SecurityLevel`]
    /// and the most recent per-service requirements; a profile may start.
    /// Reaching this stage requires the controller-reported key type, MITM
    /// protection, encryption, and encryption key size to satisfy them.
    Ready,
    /// Security failed, or the link's reported [`SecurityState`] cannot prove
    /// the configured level (for example the controller produced an
    /// unauthenticated key under a MITM requirement); a profile must not start
    /// on this link.
    Failed,
}

/// The replies and procedures [`SecurityManager`] applies on the application's
/// behalf.
#[derive(Clone, Copy, PartialEq, Eq, derive_more::Debug)]
pub enum SecurityAction {
    /// Answer `IO Capability Request`.
    ///
    /// The reply uses the stack's configured
    /// [`crate::gap::SecurityConfig::io_capability`], so this action carries no
    /// value of its own.
    ReplyIoCapability {
        /// Remote address.
        addr: BdAddr,
    },
    /// Answer `User Confirmation Request`.
    ReplyUserConfirmation {
        /// Remote address.
        addr: BdAddr,
        /// Whether the numeric comparison is accepted.
        accept: bool,
    },
    /// Answer `Link Key Request` with a stored key that satisfies the active
    /// security requirements.
    ReplyLinkKey {
        /// Remote address.
        addr: BdAddr,
        /// Link key reported earlier by the controller.
        key: LinkKey,
        /// Type reported with the key, or `None` when it is unknown.
        ///
        /// Vol 4 Part E §7.7.24 makes the host responsible for remembering the
        /// type prior to a link-key change, so it is carried with the reply.
        key_type: Option<LinkKeyType>,
    },
    /// Answer `Link Key Request` negatively because no stored key proves the
    /// active security requirements.
    ///
    /// The controller then falls back to pairing, which can produce a key of
    /// the required strength.
    RejectLinkKey {
        /// Remote address.
        addr: BdAddr,
        /// Request MITM-protected authentication for the subsequent pairing.
        ///
        /// Set when the active requirement needs an authenticated link key, so
        /// the following IO capability reply reports a
        /// `MITM Protection Required` authentication requirement
        /// (Vol 4 Part E §7.7.23).
        require_mitm: bool,
    },
    /// Answer `PIN Code Request` with the configured legacy PIN.
    ReplyPin {
        /// Remote address.
        addr: BdAddr,
        /// Legacy PIN.
        pin: PinCode,
    },
    /// Answer `User Passkey Request` with a validated passkey.
    ReplyPasskey {
        /// Remote address.
        addr: BdAddr,
        /// Passkey value. Redacted from `Debug` and `defmt` output.
        #[debug("{:?}", "***")]
        passkey: Passkey,
    },
    /// Authorize a pairing request reported as `Event::PairingRequest`.
    ///
    /// This mirrors [`crate::Host::accept_pairing`] and releases the prompt
    /// the stack is holding.
    AcceptPairing {
        /// Remote address.
        addr: BdAddr,
    },
    /// Reject the outstanding security request.
    Reject {
        /// Remote address.
        addr: BdAddr,
        /// Reason used by the negative reply.
        reason: IoCapabilityNegativeReplyReason,
    },
    /// Disconnect a link whose authentication failed.
    Disconnect {
        /// Connection handle.
        handle: ConnHandle,
        /// Disconnection reason.
        reason: DisconnectReason,
    },
}

/// A security event the application may want to surface to the user.
///
/// For the prompts the policy answers automatically, the manager has already
/// queued the reply; notices carry the values a UI needs (a numeric comparison
/// value or a passkey) plus the progress of the authentication and encryption
/// procedures. When the policy is
/// [`UserConfirmationPolicy::Deferred`] or [`PasskeyPolicy::Deferred`], the
/// prompt is left outstanding and the application must answer
/// [`SecurityNotice::UserConfirmation`] with
/// [`SecurityManager::confirm_user_confirmation`] or
/// [`SecurityNotice::UserPasskeyRequest`] with
/// [`SecurityManager::enter_passkey`]. Retrieve notices from
/// [`SecurityManager::poll_notice`].
#[derive(Clone, Copy, PartialEq, Eq, derive_more::Debug)]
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
    ///
    /// When [`SecurityPolicy::user_confirmation`] is
    /// [`UserConfirmationPolicy::Deferred`] the controller prompt is still
    /// outstanding; answer it with
    /// [`SecurityManager::confirm_user_confirmation`]. Otherwise the reply has
    /// already been queued.
    UserConfirmation {
        /// Remote address.
        addr: BdAddr,
        /// Six-digit numeric value.
        numeric_value: u32,
    },
    /// A passkey must be entered for the peer.
    ///
    /// When [`SecurityPolicy::passkey`] is [`PasskeyPolicy::Deferred`] the
    /// controller prompt is still outstanding; answer it with
    /// [`SecurityManager::enter_passkey`]. Otherwise the reply (a fixed
    /// passkey or a rejection) has already been queued.
    UserPasskeyRequest {
        /// Remote address.
        addr: BdAddr,
    },
    /// A passkey should be displayed to the user.
    UserPasskeyNotification {
        /// Remote address.
        addr: BdAddr,
        /// Passkey value.
        #[debug("{:?}", "***")]
        passkey: u32,
    },
    /// The controller asked for a legacy PIN code.
    PinCodeRequest {
        /// Remote address.
        addr: BdAddr,
    },
    /// Secure Simple Pairing completed.
    SimplePairingComplete {
        /// Connection handle when the link was known.
        handle: Option<ConnHandle>,
        /// Remote address.
        addr: BdAddr,
        /// Completion status.
        status: Status,
    },
    /// Authentication completed.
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
        /// Completion status of the encryption change or request.
        status: Status,
        /// Current `Encryption_Enabled` value.
        encryption: EncryptionEnabled,
        /// Negotiated key size in octets, or `None` when unknown.
        key_size: Option<u8>,
    },
    /// An L2CAP service is waiting for link security.
    SecurityRequired {
        /// Connection handle.
        handle: ConnHandle,
        /// Requested service PSM.
        psm: u16,
        /// Requirements that were not satisfied.
        requirements: SecurityRequirements,
    },
    /// The manager switched away from a tracked link.
    ///
    /// `SecurityRequired` for a different handle reset the per-link state
    /// before adopting the new link, so any authentication, encryption, or
    /// deferred prompt on `handle` was abandoned.
    LinkAbandoned {
        /// Previously tracked connection handle.
        handle: ConnHandle,
    },
    /// The link is authenticated but not encrypted.
    ///
    /// `ready` is true only when the configured [`SecurityLevel`] is
    /// [`SecurityLevel::Level0`], the one level that permits a profile on a
    /// plaintext link. For every other level the manager stays in
    /// [`SecurityStage::Authenticated`] and [`SecurityManager::is_ready`]
    /// remains false until encryption succeeds.
    AuthenticatedUnencrypted {
        /// Connection handle.
        handle: ConnHandle,
        /// Whether the configured level allows a profile on this plaintext
        /// link.
        ready: bool,
    },
    /// A security reply could not be delivered to the controller.
    ///
    /// When `prompt_available` is true the stack kept the pending request, so
    /// an application that wants to retry can call the corresponding
    /// `Host::reply_*` method again (or queue the action with
    /// [`SecurityManager::requeue`]). When it is false the prompt expired or
    /// was cleared, and no late answer can be delivered.
    ReplyFailed {
        /// Remote address.
        addr: BdAddr,
        /// Kind of controller prompt that could not be answered.
        kind: SecurityRequestKind,
        /// Failure status reported by the controller (or `HOST_TIMEOUT`).
        status: Status,
        /// Whether the controller prompt is still outstanding.
        prompt_available: bool,
    },
    /// An action queued by the manager could not be applied to the stack.
    ///
    /// Non-retryable failures (for example a stale reply whose prompt is gone
    /// or an invalid key) are reported instead of being dropped silently.
    ActionFailed {
        /// Remote address the action targeted, when it is address-scoped.
        addr: Option<BdAddr>,
        /// Action that failed.
        action: SecurityAction,
        /// Stack error that rejected the action.
        error: Error,
    },
}

/// How [`SecurityManager`] answers a `User Confirmation Request`
/// (Numeric Comparison, including the Just Works association model).
///
/// Numeric Comparison is only MITM-protected when the user actually compares
/// the six-digit value on both devices (Vol 2 Part H §7.2.1 step 8). A
/// `DisplayYesNo` device that wants that protection selects [`Self::Deferred`]
/// and answers the prompt from the UI; [`Self::Accept`] is equivalent to Just
/// Works and is suitable only for a `NoInputNoOutput` device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum UserConfirmationPolicy {
    /// Accept every comparison without involving the user.
    #[default]
    Accept,
    /// Reject every comparison without involving the user.
    Reject,
    /// Leave the prompt outstanding and report it as
    /// [`SecurityNotice::UserConfirmation`]. The application answers it with
    /// [`SecurityManager::confirm_user_confirmation`].
    Deferred,
}

/// How [`SecurityManager`] answers a `User Passkey Request`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum PasskeyPolicy {
    /// Answer from a fixed passkey configuration.
    Fixed(Passkey),
    /// Leave the prompt outstanding and report it as
    /// [`SecurityNotice::UserPasskeyRequest`]. The application answers it with
    /// [`SecurityManager::enter_passkey`], for example after asking the user.
    Deferred,
    /// Reject the request because the local device cannot enter a passkey
    /// (`NoInputNoOutput`).
    #[default]
    Reject,
}

/// How [`SecurityManager`] reacts to a failed authentication or pairing
/// attempt.
///
/// Vol 3 Part C §5.2.2.3 Table 5.2 requires a security policy decision after an
/// authentication failure: automatically re-initiate pairing or notify the
/// user and ask whether to retry. For bonded devices Table 5.2 requires only
/// notifying the user of the security failure, so bonded failures are never
/// retried automatically regardless of this policy. After three consecutive
/// failures the manager disconnects the link with `Authentication Failure`
/// (Vol 3 Part C §5.2.2.1.1, §5.2.2.2.1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum AuthenticationFailurePolicy {
    /// Leave the link in [`SecurityStage::Failed`] and let the application
    /// decide whether to call [`SecurityManager::retry_authentication`] or
    /// disconnect. This is the "notify user and ask" option.
    #[default]
    Notify,
    /// Automatically re-initiate authentication for a non-bonded link, subject
    /// to the authentication-failure backoff and the three-failure limit.
    Reinitiate,
}

/// The local policy applied to incoming security requests.
///
/// The IO capability is deliberately not part of this policy: the manager
/// answers `IO Capability Request` with the stack's
/// [`crate::gap::SecurityConfig::io_capability`], so the manual and automatic
/// reply paths cannot disagree.
#[derive(Clone, Copy, PartialEq, Eq, derive_more::Debug)]
pub struct SecurityPolicy {
    /// How numeric comparison confirmations are answered.
    pub user_confirmation: UserConfirmationPolicy,
    /// How `User Passkey Request` prompts are answered.
    pub passkey: PasskeyPolicy,
    /// Legacy PIN used for `PIN Code Request`.
    pub pin: PinCode,
    /// How a failed authentication or pairing attempt is handled.
    pub authentication_failure: AuthenticationFailurePolicy,
}

#[cfg(feature = "defmt")]
impl defmt::Format for SecurityAction {
    fn format(&self, f: defmt::Formatter<'_>) {
        match self {
            Self::ReplyIoCapability { addr } => {
                defmt::write!(f, "ReplyIoCapability(addr={})", addr)
            }
            Self::ReplyUserConfirmation { addr, accept } => {
                defmt::write!(f, "ReplyUserConfirmation(addr={}, accept={})", addr, accept)
            }
            Self::ReplyLinkKey {
                addr,
                key,
                key_type,
            } => {
                defmt::write!(
                    f,
                    "ReplyLinkKey(addr={}, key={}, key_type={:?})",
                    addr,
                    key,
                    key_type
                )
            }
            Self::RejectLinkKey { addr, require_mitm } => {
                defmt::write!(
                    f,
                    "RejectLinkKey(addr={}, require_mitm={})",
                    addr,
                    require_mitm
                )
            }
            Self::ReplyPin { addr, pin } => {
                defmt::write!(f, "ReplyPin(addr={}, pin={})", addr, pin)
            }
            Self::ReplyPasskey { addr, .. } => {
                defmt::write!(f, "ReplyPasskey(addr={}, passkey=***)", addr)
            }
            Self::AcceptPairing { addr } => defmt::write!(f, "AcceptPairing(addr={})", addr),
            Self::Reject { addr, reason } => {
                defmt::write!(f, "Reject(addr={}, reason={})", addr, reason)
            }
            Self::Disconnect { handle, reason } => {
                defmt::write!(f, "Disconnect(handle={}, reason={})", handle, reason)
            }
        }
    }
}

#[cfg(feature = "defmt")]
impl defmt::Format for SecurityPolicy {
    fn format(&self, f: defmt::Formatter<'_>) {
        defmt::write!(
            f,
            "SecurityPolicy(user_confirmation={}, passkey={}, pin={}, authentication_failure={})",
            self.user_confirmation,
            self.passkey,
            self.pin,
            self.authentication_failure
        )
    }
}

impl SecurityPolicy {
    /// Creates a policy that accepts numeric comparison (Just Works), rejects
    /// passkey entry, and uses the given legacy PIN.
    #[must_use]
    pub fn new(pin: PinCode) -> Self {
        Self {
            user_confirmation: UserConfirmationPolicy::Accept,
            passkey: PasskeyPolicy::Reject,
            pin,
            authentication_failure: AuthenticationFailurePolicy::Notify,
        }
    }
}

impl Default for SecurityPolicy {
    fn default() -> Self {
        Self::new(PinCode::DEFAULT)
    }
}

/// One peer's stored link key and the type reported with it.
///
/// The store is ordered from least- to most-recently used so it can evict the
/// oldest bond when [`MAX_STORED_LINK_KEYS`] is reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub struct StoredLinkKey {
    /// Remote peer address.
    pub addr: BdAddr,
    /// The link key.
    pub key: LinkKey,
    /// Reported key type, or `None` when the type is unknown.
    pub key_type: Option<LinkKeyType>,
    /// Whether this key came from a bonding pairing and must outlive the link.
    pub bonded: bool,
}

impl StoredLinkKey {
    /// A key with no reported type.
    #[must_use]
    pub const fn new(addr: BdAddr, key: LinkKey) -> Self {
        Self {
            addr,
            key,
            key_type: None,
            bonded: true,
        }
    }

    /// A key with its reported type.
    #[must_use]
    pub const fn with_type(addr: BdAddr, key: LinkKey, key_type: LinkKeyType) -> Self {
        Self {
            addr,
            key,
            key_type: Some(key_type),
            bonded: true,
        }
    }

    /// Sets whether this key came from a bonding pairing.
    #[must_use]
    pub const fn with_bonded(mut self, bonded: bool) -> Self {
        self.bonded = bonded;
        self
    }
}

/// A controller prompt the policy left for the application to answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
enum PendingInteraction {
    /// `User Confirmation Request` for the peer.
    Confirmation { addr: BdAddr },
    /// `User Passkey Request` for the peer.
    Passkey { addr: BdAddr },
}

/// Per-peer authentication-failure state for Repeat Attempts backoff.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
struct AuthFailure {
    addr: BdAddr,
    /// Consecutive failed authentication attempts.
    failures: u8,
    /// Earliest instant at which the next attempt or reply is allowed.
    retry_at: Option<Instant>,
    /// Instant the most recent failure was observed by `service`.
    last_failure: Option<Instant>,
}

/// A bounded link-security state machine.
///
/// Applications forward every core event to [`Self::handle_event`], drain
/// [`Self::poll_notice`] and call [`Self::service`] from their service pass,
/// and start their profile once [`Self::is_ready`] returns true.
#[derive(Debug)]
pub struct SecurityManager {
    stage: SecurityStage,
    handle: Option<ConnHandle>,
    /// Address of the tracked link, learned from the events that carry one.
    addr: Option<BdAddr>,
    /// Prompt the policy deferred to the application, if any.
    pending: Option<PendingInteraction>,
    authentication_requested: bool,
    encryption_requested: bool,
    /// Authoritative security snapshot reported by the controller.
    ///
    /// Readiness is derived from this state rather than from local boolean
    /// flags, so the key type, MITM protection, and encryption key size that
    /// the controller reported are all enforced.
    security: SecurityState,
    level: SecurityLevel,
    /// Most recent per-service requirements reported by
    /// `Event::SecurityRequired`; cleared when the link state is reset. It
    /// applies only to [`Self::addr`], never to another peer's request.
    requirements: SecurityRequirements,
    /// A failed authentication attempt has already been counted, so the second
    /// completion event of the same SSP attempt (`Simple Pairing Complete`
    /// followed by `Authentication Complete`) is not counted twice.
    failure_recorded_for_attempt: bool,
    /// Whether the manager should retry authentication once the link is free.
    reinitiate_authentication: bool,
    /// Whether the encryption key-size query for the current encrypted link
    /// failed, so a zero key size must fail closed instead of waiting forever.
    key_size_query_failed: bool,
    actions: Deque<SecurityAction, MAX_SECURITY_ACTIONS>,
    notices: Deque<SecurityNotice, MAX_SECURITY_NOTICES>,
    policy: SecurityPolicy,
    /// Per-peer link keys, ordered least- to most-recently used.
    link_keys: Vec<StoredLinkKey, MAX_STORED_LINK_KEYS>,
    /// Per-peer authentication-failure backoff state.
    auth_failures: Vec<AuthFailure, MAX_AUTH_FAILURE_PEERS>,
}

impl SecurityManager {
    /// Creates an idle manager with the given legacy PIN.
    #[must_use]
    pub fn new(pin: PinCode) -> Self {
        Self::with_policy(SecurityPolicy::new(pin))
    }

    /// Creates an idle manager with an explicit policy.
    #[must_use]
    pub fn with_policy(policy: SecurityPolicy) -> Self {
        Self {
            stage: SecurityStage::Idle,
            handle: None,
            addr: None,
            pending: None,
            authentication_requested: false,
            encryption_requested: false,
            security: SecurityState::NONE,
            // Security Mode 4 requires an encrypted link for every level
            // except Level 0. Applications that only use SDP/Level 0 links opt
            // out explicitly with [`Self::with_level`] or [`Self::set_level`].
            level: SecurityLevel::Level2,
            requirements: SecurityRequirements::NONE,
            failure_recorded_for_attempt: false,
            reinitiate_authentication: false,
            key_size_query_failed: false,
            actions: Deque::new(),
            notices: Deque::new(),
            policy,
            link_keys: Vec::new(),
            auth_failures: Vec::new(),
        }
    }

    /// Returns the configured GAP Security Mode 4 level.
    ///
    /// The level decides readiness together with the most recent per-service
    /// [`SecurityRequirements`]. Both are checked against the link's reported
    /// [`SecurityState`], which enforces the Table 5.8 link-key type,
    /// authentication, MITM, encryption, and encryption-key-size rules, and
    /// they also decide the minimum link-key strength accepted in a
    /// `Link Key Request`.
    #[must_use]
    pub const fn level(&self) -> SecurityLevel {
        self.level
    }

    /// Sets the minimum GAP Security Mode 4 level used to decide readiness.
    ///
    /// Level 0 allows [`Self::is_ready`] to become true on an authenticated but
    /// unencrypted link. Every other level requires encryption.
    pub fn set_level(&mut self, level: SecurityLevel) {
        self.level = level;
    }

    /// Returns a manager with the given readiness level.
    ///
    /// This is a builder for [`Self::new`] and [`Self::with_policy`].
    #[must_use]
    pub const fn with_level(mut self, level: SecurityLevel) -> Self {
        self.level = level;
        self
    }

    /// Returns the configured policy.
    #[must_use]
    pub const fn policy(&self) -> SecurityPolicy {
        self.policy
    }

    /// Replaces the policy used for subsequent requests.
    pub fn set_policy(&mut self, policy: SecurityPolicy) {
        self.policy = policy;
    }

    /// Returns the current stage.
    #[must_use]
    pub const fn stage(&self) -> SecurityStage {
        self.stage
    }

    /// Returns the connected link handle, if any.
    pub const fn handle(&self) -> Option<ConnHandle> {
        self.handle
    }

    /// Returns whether `handle` belongs to the link this manager follows.
    ///
    /// An event that cannot be attributed to the tracked link must not move
    /// the procedure: a manager that follows one link at a time has no state to
    /// apply an unrelated completion to.
    fn tracks_link(&self, handle: Option<ConnHandle>) -> bool {
        self.handle.is_some_and(|tracked| Some(tracked) == handle)
    }

    /// Returns whether the link satisfies the configured security level and a
    /// profile may start.
    ///
    /// This is true only when the link is authenticated and encrypted, or when
    /// the configured level is [`SecurityLevel::Level0`]. An authenticated but
    /// unencrypted link is reported through
    /// [`Self::is_authenticated_unencrypted`] and is deliberately **not**
    /// ready at higher levels.
    #[must_use]
    pub const fn is_ready(&self) -> bool {
        matches!(self.stage, SecurityStage::Ready)
    }

    /// Returns whether the link is authenticated but not encrypted.
    ///
    /// A profile requiring encryption must not start while this is true. It is
    /// valid for Level 0/SDP-only traffic, but check [`Self::is_ready`] against
    /// the configured level before starting a profile.
    #[must_use]
    pub const fn is_authenticated_unencrypted(&self) -> bool {
        self.security.authenticated && !self.security.encrypted()
    }

    /// Returns whether security failed on the current link.
    #[must_use]
    pub const fn failed(&self) -> bool {
        matches!(self.stage, SecurityStage::Failed)
    }

    /// Returns the stored entry for `addr`, if the manager has one.
    ///
    /// The entry carries both the key and the type reported with it. A key
    /// seeded with [`StoredLinkKey::new`] has no reported type and therefore
    /// cannot prove a link-key strength requirement; use
    /// [`StoredLinkKey::with_type`] when a persisted type is known.
    #[must_use]
    pub fn link_key(&self, addr: BdAddr) -> Option<StoredLinkKey> {
        self.link_key_entry(addr)
    }

    /// Iterates over the stored peers in least- to most-recently used order.
    ///
    /// This is intended for an application that persists bonds: the manager
    /// itself never writes them to storage. Each entry carries the address,
    /// key, and reported type, so an application can seed the store again with
    /// [`Self::store_link_key`].
    pub fn link_keys(&self) -> impl Iterator<Item = StoredLinkKey> + '_ {
        self.link_keys.iter().copied()
    }

    /// Stores or replaces the link key for `entry.addr`.
    ///
    /// Returns [`Error::InvalidParameter`] for an all-zero key without changing
    /// the store. An entry with a reported type can satisfy the matching link-key
    /// strength requirement; an entry without one cannot prove a Table 5.8
    /// requirement and is only offered when the active level does not
    /// constrain the key type. Storing again for an existing peer refreshes its
    /// recency. When the store is full, the least-recently used non-bonded
    /// entry is evicted first, so a transient pairing cannot evict a persisted
    /// bond; if every entry is bonded, the least-recently used bond is evicted.
    pub fn store_link_key(&mut self, entry: StoredLinkKey) -> Result<(), Error> {
        // Vol 2 Part H §3.2.4: an all-zero link key is discarded, never used.
        if entry.key.is_zero() {
            return Err(Error::InvalidParameter);
        }
        if let Some(index) = self.find_link_key(entry.addr) {
            // Re-pairing or re-seeding refreshes the entry's recency.
            let _ = self.link_keys.remove(index);
        } else if self.link_keys.is_full() {
            let index = self
                .link_keys
                .iter()
                .position(|stored| !stored.bonded)
                .unwrap_or(0);
            let _ = self.link_keys.remove(index);
        }
        let _ = self.link_keys.push(entry);
        Ok(())
    }

    /// Clears every stored link key.
    ///
    /// The next link key request for any peer is rejected so the controller
    /// falls back to pairing. Unlike dropping the whole manager this keeps the
    /// configured policy, so forcing a fresh bond does not silently reset it.
    /// Use [`Self::forget`] to drop a single bond.
    pub fn clear_link_key(&mut self) {
        self.link_keys.clear();
    }

    /// Forgets the link key stored for `addr`.
    ///
    /// Keys for other peers are kept, so forgetting one bond does not unpair a
    /// different device.
    pub fn forget(&mut self, addr: BdAddr) {
        if let Some(index) = self.find_link_key(addr) {
            let _ = self.link_keys.remove(index);
        }
    }

    /// Returns the stored entry for `addr`, if any.
    fn link_key_entry(&self, addr: BdAddr) -> Option<StoredLinkKey> {
        self.find_link_key(addr).map(|index| self.link_keys[index])
    }

    /// Returns the index of the entry for `addr`, if any.
    fn find_link_key(&self, addr: BdAddr) -> Option<usize> {
        self.link_keys.iter().position(|entry| entry.addr == addr)
    }

    /// Starts security for a freshly connected link.
    ///
    /// A Level 0 policy with no active requirement skips authentication entirely
    /// so SDP-only traffic does not trigger pairing prompts (Vol 3 Part C
    /// §5.2.2.8).
    pub fn on_connected(&mut self, handle: ConnHandle) {
        self.reset();
        self.handle = Some(handle);
        self.stage = if matches!(self.level, SecurityLevel::Level0)
            && !self.requirements.requires_authentication()
            && !self.requirements.requires_encryption()
        {
            if self.satisfied() {
                SecurityStage::Ready
            } else {
                SecurityStage::Failed
            }
        } else {
            SecurityStage::Authenticating
        };
    }

    /// Clears the per-link state but keeps the stored link keys, per-peer
    /// authentication-failure backoff, and policy.
    pub fn reset(&mut self) {
        self.reset_link_state();
        self.actions.clear();
        self.notices.clear();
    }

    /// Clears the fields describing the tracked link, keeping queued actions
    /// and notices that may belong to a different peer.
    fn reset_link_state(&mut self) {
        self.stage = SecurityStage::Idle;
        self.handle = None;
        self.addr = None;
        self.pending = None;
        self.authentication_requested = false;
        self.encryption_requested = false;
        self.security = SecurityState::NONE;
        self.requirements = SecurityRequirements::NONE;
        self.failure_recorded_for_attempt = false;
        self.reinitiate_authentication = false;
        self.key_size_query_failed = false;
    }

    /// Handles a link-security core event and queues the configured reply.
    ///
    /// A security event also queues a [`SecurityNotice`] describing it;
    /// unrelated events produce no notice. Every notice, including the
    /// transitions the manager derives itself such as
    /// [`SecurityNotice::AuthenticatedUnencrypted`], is appended to the bounded
    /// notice queue and retrieved with [`Self::poll_notice`].
    ///
    /// Only events for the tracked link are applied. An authentication or
    /// encryption completion carrying any other handle is ignored, and
    /// `Event::Disconnected` resets the per-link state without dropping the
    /// stored bonds.
    ///
    /// A full action queue drops the new reply; the stack bounds the number of
    /// outstanding security requests, so this only happens when the caller does
    /// not service the manager. A full notice queue likewise drops the new
    /// notice, so drain it on every service pass.
    pub fn handle_event(&mut self, event: &Event<'_>) {
        match event {
            Event::Connected { handle, addr, .. } if self.handle == Some(*handle) => {
                // Learn the peer address early so per-peer failure backoff can
                // apply to a reconnection before the first controller prompt.
                self.addr = Some(*addr);
            }
            Event::LinkKeyRequest {
                addr,
                remote_supports_ssp,
            } => {
                self.failure_recorded_for_attempt = false;
                let required = self.link_key_level(*addr);
                // Asking for MITM protection only makes sense for a pairing
                // that uses Secure Simple Pairing; a known legacy peer uses the
                // non-SSP column of Table 5.8.
                let require_mitm = required.as_u8() >= SecurityLevel::Level3.as_u8()
                    && remote_supports_ssp.unwrap_or(true);
                let action = match self.link_key_entry(*addr) {
                    Some(entry) => {
                        if link_key_meets_level(entry.key_type, required, *remote_supports_ssp) {
                            SecurityAction::ReplyLinkKey {
                                addr: *addr,
                                key: entry.key,
                                key_type: entry.key_type,
                            }
                        } else {
                            SecurityAction::RejectLinkKey {
                                addr: *addr,
                                require_mitm,
                            }
                        }
                    }
                    // Without a key for this peer, reject so the controller
                    // falls back to Secure Simple Pairing.
                    None => SecurityAction::RejectLinkKey {
                        addr: *addr,
                        require_mitm,
                    },
                };
                self.queue(action);
                self.notify(SecurityNotice::LinkKeyRequest { addr: *addr });
            }
            Event::LinkKeyNotification {
                handle,
                addr,
                key,
                key_type,
                bonded,
                security,
            } => {
                // Vol 2 Part H §3.2.4: an all-zero key is discarded. The host
                // rejects it before emitting the event; ignore a synthetic one
                // here too so it can never enter the store or be reported.
                if key.is_zero() {
                    return;
                }
                // A changed combination key preserves the strength of the key
                // it replaces, so it keeps a previously reported type for the
                // same peer. Any other type is recorded as reported.
                let previous_type = self.link_key_entry(*addr).and_then(|entry| entry.key_type);
                let stored_type = match (*key_type, previous_type) {
                    (LinkKeyType::ChangedCombination, Some(previous)) => Some(previous),
                    (LinkKeyType::ChangedCombination, None) => None,
                    (reported, _) => Some(reported),
                };
                let _ = self.store_link_key(StoredLinkKey {
                    addr: *addr,
                    key: *key,
                    key_type: stored_type,
                    bonded: *bonded,
                });
                self.clear_authentication_failure(*addr);
                self.notify(SecurityNotice::LinkKeyGenerated {
                    addr: *addr,
                    key_type: *key_type,
                });
                let belongs = match handle {
                    Some(handle) => self.tracks_link(Some(*handle)),
                    None => self.addr == Some(*addr),
                };
                if belongs {
                    if self.addr.is_none() {
                        self.addr = Some(*addr);
                    }
                    self.record_security(Some(*addr), *security);
                    self.failure_recorded_for_attempt = false;
                    self.reinitiate_authentication = false;
                    self.advance();
                }
            }
            Event::IoCapabilityRequest { addr } => {
                self.failure_recorded_for_attempt = false;
                self.queue(SecurityAction::ReplyIoCapability { addr: *addr });
                self.notify(SecurityNotice::IoCapabilityRequest { addr: *addr });
            }
            Event::UserConfirmationRequest {
                addr,
                numeric_value,
            } => {
                self.failure_recorded_for_attempt = false;
                match self.policy.user_confirmation {
                    UserConfirmationPolicy::Accept => {
                        self.queue(SecurityAction::ReplyUserConfirmation {
                            addr: *addr,
                            accept: true,
                        });
                    }
                    UserConfirmationPolicy::Reject => {
                        self.queue(SecurityAction::ReplyUserConfirmation {
                            addr: *addr,
                            accept: false,
                        });
                    }
                    UserConfirmationPolicy::Deferred => {
                        self.pending = Some(PendingInteraction::Confirmation { addr: *addr });
                    }
                }
                self.notify(SecurityNotice::UserConfirmation {
                    addr: *addr,
                    numeric_value: *numeric_value,
                });
            }
            Event::UserPasskeyRequest { addr } => {
                self.failure_recorded_for_attempt = false;
                match self.policy.passkey {
                    PasskeyPolicy::Fixed(passkey) => self.queue(SecurityAction::ReplyPasskey {
                        addr: *addr,
                        passkey,
                    }),
                    PasskeyPolicy::Reject => self.queue(SecurityAction::Reject {
                        addr: *addr,
                        reason: IoCapabilityNegativeReplyReason::PIN_OR_KEY_MISSING,
                    }),
                    PasskeyPolicy::Deferred => {
                        self.pending = Some(PendingInteraction::Passkey { addr: *addr });
                    }
                }
                self.notify(SecurityNotice::UserPasskeyRequest { addr: *addr });
            }
            Event::UserPasskeyNotification { addr, passkey } => {
                self.notify(SecurityNotice::UserPasskeyNotification {
                    addr: *addr,
                    passkey: *passkey,
                });
            }
            Event::PinCodeRequest { addr } => {
                self.failure_recorded_for_attempt = false;
                self.queue(SecurityAction::ReplyPin {
                    addr: *addr,
                    pin: self.policy.pin,
                });
                self.notify(SecurityNotice::PinCodeRequest { addr: *addr });
            }
            Event::SimplePairingComplete {
                handle,
                addr,
                status,
                security,
            } if self.tracks_link(*handle) => {
                self.notify(SecurityNotice::SimplePairingComplete {
                    handle: *handle,
                    addr: *addr,
                    status: *status,
                });
                self.apply_authentication_result(*addr, *status, *security);
            }
            Event::AuthenticationComplete {
                handle,
                addr,
                status,
                security,
            } if self.tracks_link(*handle) => {
                // Queue the event notice before any derived notice so a
                // caller draining the queue sees them in event order.
                self.notify(SecurityNotice::AuthenticationComplete {
                    handle: *handle,
                    addr: *addr,
                    status: *status,
                });
                self.apply_authentication_result(*addr, *status, *security);
            }
            Event::EncryptionChanged {
                handle,
                status,
                encryption,
                key_size,
                security,
            } if self.handle == Some(*handle) => {
                // Queue the event notice before the derived plaintext notice.
                self.notify(SecurityNotice::EncryptionChanged {
                    handle: *handle,
                    status: *status,
                    encryption: *encryption,
                    key_size: *key_size,
                });
                self.record_security(self.addr, *security);
                self.encryption_requested = false;
                if encryption.is_enabled() {
                    if !status.is_success() && self.security.key_size == 0 {
                        // The encryption key-size query failed or returned an
                        // unusable value. The key size cannot be checked, so
                        // fail closed instead of waiting forever for a second
                        // event that will not arrive.
                        self.key_size_query_failed = true;
                        if self.security.authenticated || !self.authentication_required() {
                            self.settle();
                        }
                    } else {
                        // Only judge the link once authentication has completed:
                        // a peer-triggered encryption can arrive while the
                        // authentication procedure is still running.
                        if status.is_success() {
                            self.key_size_query_failed = false;
                        }
                        self.settle_if_ready_to_decide();
                    }
                } else {
                    self.key_size_query_failed = false;
                    if self.security.authenticated || !self.authentication_required() {
                        // The peer accepted an unencrypted link or the controller
                        // rejected encryption. Never report this as ready unless
                        // the configured level and requirements permit a plaintext
                        // link; otherwise wait for a retried `SecurityRequired`.
                        if self.encryption_required() {
                            self.stage = SecurityStage::Authenticated;
                        } else if self.satisfied() {
                            self.stage = SecurityStage::Ready;
                        } else {
                            self.stage = SecurityStage::Failed;
                        }
                        self.notify_unencrypted();
                    }
                }
            }
            Event::SecurityReplyFailed {
                addr,
                kind,
                status,
                prompt_available,
            } => {
                if !prompt_available {
                    match (kind, self.pending) {
                        (
                            SecurityRequestKind::UserConfirmation,
                            Some(PendingInteraction::Confirmation { addr: pending_addr }),
                        )
                        | (
                            SecurityRequestKind::UserPasskey,
                            Some(PendingInteraction::Passkey { addr: pending_addr }),
                        ) if pending_addr == *addr => {
                            self.pending = None;
                        }
                        _ => {}
                    }
                }
                self.notify(SecurityNotice::ReplyFailed {
                    addr: *addr,
                    kind: *kind,
                    status: *status,
                    prompt_available: *prompt_available,
                });
            }
            Event::Disconnected { handle, .. } => {
                // Losing the tracked link invalidates the procedure it was
                // running. Bonds and policy outlive the connection, so they
                // stay in the store.
                if self.handle == Some(*handle) {
                    self.reset();
                }
            }
            Event::SecurityRequired {
                handle,
                addr,
                psm,
                requirements,
            } => {
                if let Some(previous) = self.handle
                    && previous != *handle
                {
                    // This manager follows one link at a time. Adopting a new
                    // handle must not apply the abandoned link's procedure or
                    // security result to it.
                    self.reset_link_state();
                    self.notify(SecurityNotice::LinkAbandoned { handle: previous });
                }
                self.handle = Some(*handle);
                self.addr = Some(*addr);
                self.requirements = *requirements;
                if requirements.requires_authentication() && !self.security.authenticated {
                    self.stage = SecurityStage::Authenticating;
                    self.authentication_requested = false;
                    self.failure_recorded_for_attempt = false;
                } else if requirements.requires_encryption() && !self.security.encrypted() {
                    self.stage = SecurityStage::Encrypting;
                    self.encryption_requested = false;
                }
                self.notify(SecurityNotice::SecurityRequired {
                    handle: *handle,
                    psm: *psm,
                    requirements: *requirements,
                });
            }
            _ => {}
        }
    }

    /// Returns the next queued action.
    ///
    /// Applications normally use [`Self::service`] instead.
    pub fn pop_action(&mut self) -> Option<SecurityAction> {
        self.actions.pop_front()
    }

    /// Returns the next queued security notice.
    ///
    /// This is the only way to receive notices: [`Self::handle_event`] queues
    /// both the notice describing the triggering core event and the transitions
    /// the manager derives itself, notably
    /// [`SecurityNotice::AuthenticatedUnencrypted`] when encryption is
    /// unavailable. Drain the queue alongside [`Self::service`] to surface the
    /// distinction between an encrypted and a plaintext ready link.
    ///
    /// The queue is bounded by `MAX_SECURITY_NOTICES`; a caller that does not
    /// drain it between bursts of controller prompts can lose the newest
    /// notices.
    pub fn poll_notice(&mut self) -> Option<SecurityNotice> {
        self.notices.pop_front()
    }

    /// Puts an action back at the front of the queue after a retryable failure.
    pub fn requeue(&mut self, action: SecurityAction) {
        let _ = self.actions.push_front(action);
    }

    /// Authorizes the pairing request reported as `Event::PairingRequest`.
    ///
    /// Call this from the event handler; the reply is applied by the next
    /// [`Self::service`] pass, so the manager stays the single place that
    /// answers controller prompts. This is the queued equivalent of
    /// [`crate::Host::accept_pairing`].
    pub fn accept_pairing(&mut self, addr: BdAddr) {
        self.queue(SecurityAction::AcceptPairing { addr });
    }

    /// Answers a deferred [`SecurityNotice::UserConfirmation`] prompt.
    ///
    /// The reply is applied by the next [`Self::service`] pass. Returns
    /// [`Error::NotFound`] when no deferred numeric comparison for `addr` is
    /// outstanding, so an answer that arrives after the prompt timed out does
    /// not reply to a different one. Only prompts produced by
    /// [`UserConfirmationPolicy::Deferred`] are held; when the policy answers
    /// automatically there is nothing to confirm here.
    pub fn confirm_user_confirmation(&mut self, addr: BdAddr, accept: bool) -> Result<(), Error> {
        if self.pending != Some(PendingInteraction::Confirmation { addr }) {
            return Err(Error::NotFound);
        }
        self.pending = None;
        self.queue(SecurityAction::ReplyUserConfirmation { addr, accept });
        Ok(())
    }

    /// Answers a deferred [`SecurityNotice::UserPasskeyRequest`] prompt.
    ///
    /// The reply is applied by the next [`Self::service`] pass. Returns
    /// [`Error::NotFound`] when no deferred passkey prompt for `addr` is
    /// outstanding.
    pub fn enter_passkey(&mut self, addr: BdAddr, passkey: Passkey) -> Result<(), Error> {
        if self.pending != Some(PendingInteraction::Passkey { addr }) {
            return Err(Error::NotFound);
        }
        self.pending = None;
        self.queue(SecurityAction::ReplyPasskey { addr, passkey });
        Ok(())
    }

    /// Rejects an outstanding pairing or security prompt for `addr`.
    ///
    /// Call this from the event handler; the negative reply is applied by the
    /// next [`Self::service`] pass. This is the queued equivalent of
    /// [`crate::Host::reject_pairing`]. It also declines a prompt left
    /// outstanding by [`UserConfirmationPolicy::Deferred`] or
    /// [`PasskeyPolicy::Deferred`].
    pub fn reject_pairing(&mut self, addr: BdAddr, reason: IoCapabilityNegativeReplyReason) {
        self.pending = None;
        self.queue(SecurityAction::Reject { addr, reason });
    }

    /// Drops the link, for example after refusing to pair with an unknown peer.
    ///
    /// Call this from the event handler; the disconnect is applied by the next
    /// [`Self::service`] pass.
    pub fn disconnect(&mut self, handle: ConnHandle, reason: DisconnectReason) {
        self.queue(SecurityAction::Disconnect { handle, reason });
    }

    /// Applies queued replies and then drives authentication/encryption.
    ///
    /// Retryable failures (`WouldBlock`, `NoResources`) keep the action queued
    /// and stop for this pass; the next call retries it. The manager may queue
    /// replies or authentication/encryption requests, so callers must drain the
    /// stack's pending HCI commands after this pass.
    ///
    /// Per-peer authentication-failure backoff is evaluated against `now`
    /// (Vol 2 Part H §5.1): replies and new authentication attempts for a peer
    /// that recently failed are held until its waiting interval elapses.
    pub fn service<
        const MAX_CONNECTIONS: usize,
        const MAX_L2CAP_CHANNELS: usize,
        const ACL_MTU: usize,
        const L2CAP_MTU: usize,
        const MAX_EVENTS: usize,
        const SCO_MTU: usize,
        const MAX_DEVICES: usize,
    >(
        &mut self,
        now: Instant,
        stack: &mut Host<
            MAX_CONNECTIONS,
            MAX_L2CAP_CHANNELS,
            ACL_MTU,
            L2CAP_MTU,
            MAX_EVENTS,
            SCO_MTU,
            MAX_DEVICES,
        >,
    ) {
        self.update_auth_backoff(now);
        self.apply_actions(now, stack);
        self.drive(now, stack);
    }

    /// Returns the minimum GAP level that applies to a stored link key.
    ///
    /// This is the configured readiness level raised by the most recent
    /// per-service requirement. A requirement for MITM protection raises it to
    /// Level 3 because Table 5.8 lets only an authenticated key provide MITM
    /// protection.
    fn link_key_level(&self, addr: BdAddr) -> SecurityLevel {
        // Per-service requirements belong to the tracked link's peer only; a
        // request for another peer must not inherit them.
        let requirements = if self.addr == Some(addr) {
            self.requirements
        } else {
            SecurityRequirements::NONE
        };
        let level = if requirements.level.as_u8() > self.level.as_u8() {
            requirements.level
        } else {
            self.level
        };
        if requirements.requires_mitm_protection() && level.as_u8() < SecurityLevel::Level3.as_u8()
        {
            SecurityLevel::Level3
        } else {
            level
        }
    }

    fn queue(&mut self, action: SecurityAction) {
        let _ = self.actions.push_back(action);
    }

    fn notify(&mut self, notice: SecurityNotice) {
        let _ = self.notices.push_back(notice);
    }

    /// Queues the plaintext-link notice for the current handle.
    fn notify_unencrypted(&mut self) {
        let Some(handle) = self.handle else {
            return;
        };
        self.notify(SecurityNotice::AuthenticatedUnencrypted {
            handle,
            ready: matches!(self.stage, SecurityStage::Ready),
        });
    }

    /// Applies an authentication or pairing completion for `addr`.
    ///
    /// Both `Simple Pairing Complete` and `Authentication Complete` end a
    /// security phase and carry the resulting link state. Authentication
    /// success and failure handling is shared so an initiator that receives
    /// both events ends in the same state; a failure already recorded by the
    /// pairing phase is not counted twice.
    fn apply_authentication_result(
        &mut self,
        addr: BdAddr,
        status: Status,
        security: SecurityState,
    ) {
        self.addr = Some(addr);
        // The pairing stage that produced any deferred prompt is over.
        self.pending = None;
        self.record_security(Some(addr), security);
        if status.is_success() {
            self.clear_authentication_failure(addr);
            self.authentication_requested = false;
            self.failure_recorded_for_attempt = false;
            self.reinitiate_authentication = false;
            self.advance();
            return;
        }
        self.stage = SecurityStage::Failed;
        if self.failure_recorded_for_attempt {
            // The second completion event for the same failed attempt (for
            // example `Simple Pairing Complete` then `Authentication Complete`)
            // must not count as another failure.
            return;
        }
        self.failure_recorded_for_attempt = true;
        self.record_authentication_failure(addr);
        let failures = self.authentication_failure_count(addr);
        if failures >= MAX_AUTH_FAILURE_ATTEMPTS {
            // Vol 3 Part C §5.2.2.1.1/§5.2.2.2.1: after three consecutive
            // pairing failures disconnect with Authentication Failure.
            if let Some(handle) = self.handle {
                self.queue(SecurityAction::Disconnect {
                    handle,
                    reason: DisconnectReason::AUTHENTICATION_FAILURE,
                });
            }
            return;
        }
        // Table 5.2: non-bonded failures may automatically re-initiate pairing
        // when the policy selects it; bonded failures only notify the user.
        if matches!(
            self.policy.authentication_failure,
            AuthenticationFailurePolicy::Reinitiate
        ) && !self.authentication_failure_is_bonded(addr)
        {
            self.reinitiate_authentication = true;
        }
    }

    /// Returns the number of consecutive failures recorded for `addr`.
    fn authentication_failure_count(&self, addr: BdAddr) -> u8 {
        self.auth_failures
            .iter()
            .find(|record| record.addr == addr)
            .map_or(0, |record| record.failures)
    }

    /// Returns whether the failed link for `addr` was bonded.
    ///
    /// A stored bond is authoritative when present; otherwise the link's
    /// reported bond flag is used.
    fn authentication_failure_is_bonded(&self, addr: BdAddr) -> bool {
        match self.link_key_entry(addr) {
            Some(entry) => entry.bonded,
            None => self.security.bonded,
        }
    }

    /// Clears a failed authentication stage so [`Self::service`] retries
    /// authentication.
    ///
    /// This is the application-driven option for
    /// [`AuthenticationFailurePolicy::Notify`] after the user accepted a
    /// pairing retry (Vol 3 Part C §5.2.2.3 Table 5.2). The authentication
    /// failure backoff and three-failure limit still apply.
    pub fn retry_authentication(&mut self) -> Result<(), Error> {
        let Some(_handle) = self.handle else {
            return Err(Error::NotFound);
        };
        if !matches!(self.stage, SecurityStage::Failed) {
            return Err(Error::UnexpectedEvent);
        }
        self.stage = SecurityStage::Authenticating;
        self.authentication_requested = false;
        self.reinitiate_authentication = false;
        self.failure_recorded_for_attempt = false;
        Ok(())
    }

    /// Records a failed authentication attempt for `addr`.
    fn record_authentication_failure(&mut self, addr: BdAddr) {
        if let Some(record) = self
            .auth_failures
            .iter_mut()
            .find(|record| record.addr == addr)
        {
            record.failures = record.failures.saturating_add(1);
            record.retry_at = None;
            record.last_failure = None;
            return;
        }
        if self.auth_failures.is_full() {
            let _ = self.auth_failures.remove(0);
        }
        let _ = self.auth_failures.push(AuthFailure {
            addr,
            failures: 1,
            retry_at: None,
            last_failure: None,
        });
    }

    /// Clears the failure counter for `addr` after a successful authentication.
    fn clear_authentication_failure(&mut self, addr: BdAddr) {
        if let Some(index) = self
            .auth_failures
            .iter()
            .position(|record| record.addr == addr)
        {
            let _ = self.auth_failures.remove(index);
        }
    }

    /// Starts backoff timers for newly recorded failures and drops records
    /// whose peer has been failure-free for the idle period.
    fn update_auth_backoff(&mut self, now: Instant) {
        let mut index = 0;
        while index < self.auth_failures.len() {
            let record = &mut self.auth_failures[index];
            if record.retry_at.is_none() {
                record.last_failure = Some(now);
                record.retry_at = Some(now.wrapping_add(auth_failure_backoff(record.failures)));
                index += 1;
                continue;
            }
            let idle = record.last_failure.is_some_and(|last| {
                Instant::reached(now, last.wrapping_add(AUTH_FAILURE_IDLE_RESET))
            });
            if idle {
                let _ = self.auth_failures.remove(index);
            } else {
                index += 1;
            }
        }
    }

    /// Returns whether a reply or new authentication for `addr` may proceed.
    fn auth_retry_allowed(&self, now: Instant, addr: BdAddr) -> bool {
        match self.auth_failures.iter().find(|record| record.addr == addr) {
            Some(record) => record
                .retry_at
                .is_some_and(|deadline| Instant::reached(now, deadline)),
            None => true,
        }
    }

    /// Records the authoritative link security carried by an event.
    ///
    /// A link reusing a stored bond does not report the link-key type again,
    /// so when the event leaves it unknown it is filled in from the type the
    /// manager stored for the peer. That keeps the GAP level check meaningful
    /// across reconnections, where the controller only reports the
    /// authentication result and the encryption state.
    fn record_security(&mut self, addr: Option<BdAddr>, mut state: SecurityState) {
        if state.key_type.is_none()
            && let Some(key_type) = addr
                .and_then(|addr| self.link_key_entry(addr))
                .and_then(|entry| entry.key_type)
        {
            state.key_type = Some(key_type);
        }
        // Derive MITM protection from the effective key type even when the
        // event already carries one, so an authenticated stored key satisfies
        // Level 3 and a weaker key clears any stale value (Vol 3 Part C
        // §5.2.2.8).
        state.mitm_protected =
            state.authenticated && state.key_type.is_some_and(link_key_type_is_authenticated);
        self.security = state;
    }

    /// Returns whether the recorded state proves the configured level and the
    /// latest per-service requirements.
    ///
    /// This is the single readiness predicate: it enforces the Table 5.8
    /// authentication, MITM, encryption, key-size, and link-key-type rules
    /// instead of trusting a local "authenticated and encrypted" flag.
    fn satisfied(&self) -> bool {
        self.security.meets_level(self.level) && self.requirements.is_satisfied_by(self.security)
    }

    /// Returns whether the link needs authentication before readiness can be
    /// decided for the configured level or the latest requirement.
    fn authentication_required(&self) -> bool {
        (self.level as u8) >= (SecurityLevel::Level2 as u8)
            || self.requirements.requires_authentication()
            // Level 1 requires authentication only once the link is encrypted.
            || (matches!(self.level, SecurityLevel::Level1) && self.security.encrypted())
    }

    /// Moves the stage to the best state the recorded security justifies.
    ///
    /// Used when authentication completes: it may still need an encryption
    /// procedure, so it can stop at [`SecurityStage::Encrypting`]. Readiness
    /// and failure are only decided once encryption is not required or has
    /// already run.
    fn advance(&mut self) {
        if self.security.encrypted() {
            // Peer-triggered encryption may have completed before the final
            // authentication event; settle only once authentication is known.
            self.settle_if_ready_to_decide();
            return;
        }
        if self.encryption_required() {
            // Wait for the encryption procedure before deciding: a key size is
            // only negotiated once encryption is enabled.
            self.stage = SecurityStage::Encrypting;
            return;
        }
        if self.satisfied() {
            let was_ready = matches!(self.stage, SecurityStage::Ready);
            self.stage = SecurityStage::Ready;
            if !was_ready {
                self.notify_unencrypted();
            }
        } else if self.security.authenticated || !self.authentication_required() {
            // Nothing left to request can add the missing property.
            self.stage = SecurityStage::Failed;
        }
    }

    /// Finalizes the stage once encryption has been observed.
    fn settle(&mut self) {
        self.encryption_requested = false;
        if self.satisfied() {
            self.stage = SecurityStage::Ready;
        } else if self.security.encrypted()
            && self.security.key_size == 0
            && !self.key_size_query_failed
        {
            // The key size is reported as zero until `Read Encryption Key
            // Size` completes, and a follow-up `Encryption Change` carries it.
            // Do not declare failure while that query is still outstanding. A
            // query that failed sets `key_size_query_failed` so this fails
            // closed instead of waiting forever.
        } else {
            self.stage = SecurityStage::Failed;
        }
    }

    /// Finalizes the stage once authentication has completed.
    fn settle_if_ready_to_decide(&mut self) {
        if self.security.authenticated || !self.authentication_required() {
            self.settle();
        }
    }

    /// Returns whether the configured level or the latest requirement needs an
    /// encrypted link.
    const fn encryption_required(&self) -> bool {
        !matches!(self.level, SecurityLevel::Level0) || self.requirements.requires_encryption()
    }

    fn apply_actions<
        const MAX_CONNECTIONS: usize,
        const MAX_L2CAP_CHANNELS: usize,
        const ACL_MTU: usize,
        const L2CAP_MTU: usize,
        const MAX_EVENTS: usize,
        const SCO_MTU: usize,
        const MAX_DEVICES: usize,
    >(
        &mut self,
        now: Instant,
        stack: &mut Host<
            MAX_CONNECTIONS,
            MAX_L2CAP_CHANNELS,
            ACL_MTU,
            L2CAP_MTU,
            MAX_EVENTS,
            SCO_MTU,
            MAX_DEVICES,
        >,
    ) {
        while let Some(action) = self.actions.pop_front() {
            if let Some(addr) = action_addr(&action)
                && !self.auth_retry_allowed(now, addr)
            {
                let _ = self.actions.push_front(action);
                break;
            }
            let result = match action {
                SecurityAction::ReplyIoCapability { addr } => {
                    // The stack owns the IO capability, so the automatic and
                    // manager-driven replies always agree.
                    let capability = stack.security_config().io_capability;
                    stack.reply_io_capability(addr, capability)
                }
                SecurityAction::ReplyUserConfirmation { addr, accept } => {
                    stack.reply_user_confirmation(addr, accept)
                }
                SecurityAction::ReplyLinkKey {
                    addr,
                    key,
                    key_type,
                } => stack.reply_link_key(addr, &key, key_type),
                SecurityAction::RejectLinkKey { addr, require_mitm } => {
                    let result = stack
                        .reject_pairing(addr, IoCapabilityNegativeReplyReason::PIN_OR_KEY_MISSING);
                    if result.is_ok() && require_mitm {
                        // §7.7.23: ask for MITM protection in the pairing that
                        // follows the negative link-key reply.
                        stack.request_mitm_protection(addr);
                    }
                    result
                }
                SecurityAction::ReplyPin { addr, pin } => stack.reply_pin(addr, pin.as_bytes()),
                SecurityAction::ReplyPasskey { addr, passkey } => {
                    stack.reply_passkey(addr, passkey)
                }
                SecurityAction::AcceptPairing { addr } => stack.accept_pairing(addr),
                SecurityAction::Reject { addr, reason } => stack.reject_pairing(addr, reason),
                SecurityAction::Disconnect { handle, reason } => stack.disconnect(handle, reason),
            };
            match result {
                Ok(()) => {}
                Err(error) if retryable(error) => {
                    let _ = self.actions.push_front(action);
                    break;
                }
                Err(error) => {
                    // The action could not be applied (the prompt already
                    // expired, the link is gone, or the value is invalid).
                    // Report it instead of dropping it silently.
                    self.notify(SecurityNotice::ActionFailed {
                        addr: action_addr(&action),
                        action,
                        error,
                    });
                }
            }
        }
    }

    fn drive<
        const MAX_CONNECTIONS: usize,
        const MAX_L2CAP_CHANNELS: usize,
        const ACL_MTU: usize,
        const L2CAP_MTU: usize,
        const MAX_EVENTS: usize,
        const SCO_MTU: usize,
        const MAX_DEVICES: usize,
    >(
        &mut self,
        now: Instant,
        stack: &mut Host<
            MAX_CONNECTIONS,
            MAX_L2CAP_CHANNELS,
            ACL_MTU,
            L2CAP_MTU,
            MAX_EVENTS,
            SCO_MTU,
            MAX_DEVICES,
        >,
    ) {
        let Some(handle) = self.handle else {
            return;
        };

        match self.stage {
            SecurityStage::Failed if self.reinitiate_authentication => {
                if self
                    .addr
                    .is_some_and(|addr| !self.auth_retry_allowed(now, addr))
                {
                    return;
                }
                match stack.authenticate(now, handle) {
                    Ok(()) => {
                        self.stage = SecurityStage::Authenticating;
                        self.authentication_requested = true;
                        self.reinitiate_authentication = false;
                        self.failure_recorded_for_attempt = false;
                    }
                    Err(error) if retryable(error) => {}
                    Err(_) => self.reinitiate_authentication = false,
                }
            }
            SecurityStage::Authenticating if !self.authentication_requested => {
                if self
                    .addr
                    .is_some_and(|addr| !self.auth_retry_allowed(now, addr))
                {
                    return;
                }
                match stack.authenticate(now, handle) {
                    Ok(()) => self.authentication_requested = true,
                    Err(error) if retryable(error) => {}
                    Err(_) => self.stage = SecurityStage::Failed,
                }
            }
            SecurityStage::Encrypting if !self.encryption_requested => {
                if let Some(state) = stack.security(handle)
                    && state.encrypted()
                {
                    self.record_security(self.addr, state);
                    self.settle_if_ready_to_decide();
                } else {
                    match stack.encrypt(now, handle, true) {
                        Ok(()) => self.encryption_requested = true,
                        Err(error) if retryable(error) => {}
                        Err(_) => {
                            // Encryption cannot even be requested (the link is
                            // gone, for example). Do not report ready for a
                            // level that requires encryption; a profile that
                            // needs it reports security again.
                            if self.encryption_required() {
                                self.stage = SecurityStage::Authenticated;
                            } else if self.satisfied() {
                                self.stage = SecurityStage::Ready;
                            } else {
                                self.stage = SecurityStage::Failed;
                            }
                            self.notify_unencrypted();
                        }
                    }
                }
            }
            _ => {}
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

/// Returns the waiting interval for the given consecutive failure count.
const fn auth_failure_backoff(failures: u8) -> Duration {
    let shift = if failures == 0 {
        0
    } else {
        let exponent = (failures - 1) as u32;
        if exponent > 6 { 6 } else { exponent }
    };
    let seconds = AUTH_FAILURE_BACKOFF_BASE
        .as_secs()
        .saturating_mul(1u64 << shift);
    let max_seconds = AUTH_FAILURE_BACKOFF_MAX.as_secs();
    if seconds > max_seconds {
        AUTH_FAILURE_BACKOFF_MAX
    } else {
        Duration::from_secs(seconds)
    }
}

/// Returns the peer address a security reply applies to, if any.
fn action_addr(action: &SecurityAction) -> Option<BdAddr> {
    match action {
        SecurityAction::ReplyIoCapability { addr }
        | SecurityAction::ReplyUserConfirmation { addr, .. }
        | SecurityAction::ReplyLinkKey { addr, .. }
        | SecurityAction::RejectLinkKey { addr, .. }
        | SecurityAction::ReplyPin { addr, .. }
        | SecurityAction::ReplyPasskey { addr, .. }
        | SecurityAction::AcceptPairing { addr }
        | SecurityAction::Reject { addr, .. } => Some(*addr),
        SecurityAction::Disconnect { .. } => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SecurityState;
    use std::format;

    const PEER: BdAddr = BdAddr::new([0x99, 0x88, 0x77, 0x66, 0x55, 0x44]);

    fn handle() -> ConnHandle {
        ConnHandle::new(1).unwrap()
    }

    fn manager() -> SecurityManager {
        SecurityManager::new(PinCode::new(b"1234").unwrap())
    }

    /// State of an authenticated link whose key proves Security Mode 4 Level 2.
    fn level_two_state() -> SecurityState {
        SecurityState {
            authenticated: true,
            encryption: EncryptionEnabled::Off,
            mitm_protected: false,
            key_size: 0,
            bonded: true,
            key_type: Some(LinkKeyType::UnauthenticatedCombination),
            remote_supports_ssp: None,
        }
    }

    /// The same link with encryption enabled at `key_size` octets.
    fn level_two_encrypted_state(key_size: u8) -> SecurityState {
        SecurityState {
            encryption: EncryptionEnabled::OnAesCcm,
            key_size,
            ..level_two_state()
        }
    }

    #[test]
    fn failed_replies_are_reported_as_notices() {
        let mut security = manager();

        security.handle_event(&Event::SecurityReplyFailed {
            addr: PEER,
            kind: SecurityRequestKind::LinkKey,
            status: Status::COMMAND_DISALLOWED,
            prompt_available: true,
        });
        assert_eq!(
            security.poll_notice(),
            Some(SecurityNotice::ReplyFailed {
                addr: PEER,
                kind: SecurityRequestKind::LinkKey,
                status: Status::COMMAND_DISALLOWED,
                prompt_available: true,
            })
        );
    }

    #[test]
    fn prompts_queue_the_configured_replies() {
        let mut security = manager();

        security.handle_event(&Event::IoCapabilityRequest { addr: PEER });
        assert_eq!(
            security.poll_notice(),
            Some(SecurityNotice::IoCapabilityRequest { addr: PEER })
        );
        assert_eq!(
            security.pop_action(),
            Some(SecurityAction::ReplyIoCapability { addr: PEER })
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
                reason: IoCapabilityNegativeReplyReason::PIN_OR_KEY_MISSING,
            })
        );
    }

    #[test]
    fn pairing_authorization_is_queued_through_the_manager() {
        let mut security = manager();

        security.accept_pairing(PEER);
        assert_eq!(
            security.pop_action(),
            Some(SecurityAction::AcceptPairing { addr: PEER })
        );

        security.reject_pairing(
            PEER,
            IoCapabilityNegativeReplyReason::AUTHENTICATION_FAILURE,
        );
        assert_eq!(
            security.pop_action(),
            Some(SecurityAction::Reject {
                addr: PEER,
                reason: IoCapabilityNegativeReplyReason::AUTHENTICATION_FAILURE,
            })
        );

        security.disconnect(handle(), DisconnectReason::AUTHENTICATION_FAILURE);
        assert_eq!(
            security.pop_action(),
            Some(SecurityAction::Disconnect {
                handle: handle(),
                reason: DisconnectReason::AUTHENTICATION_FAILURE,
            })
        );
    }

    #[test]
    fn a_configured_passkey_is_used() {
        let mut security = manager();
        let mut policy = security.policy();
        policy.passkey = PasskeyPolicy::Fixed(Passkey::new(42).unwrap());
        security.set_policy(policy);

        security.handle_event(&Event::UserPasskeyRequest { addr: PEER });
        assert_eq!(
            security.pop_action(),
            Some(SecurityAction::ReplyPasskey {
                addr: PEER,
                passkey: Passkey::new(42).unwrap(),
            })
        );
    }

    #[test]
    fn a_deferred_confirmation_is_answered_by_the_application() {
        let mut security = manager();
        let mut policy = security.policy();
        policy.user_confirmation = UserConfirmationPolicy::Deferred;
        security.set_policy(policy);

        security.handle_event(&Event::UserConfirmationRequest {
            addr: PEER,
            numeric_value: 123_456,
        });
        // Nothing is queued until the application decides.
        assert_eq!(security.pop_action(), None);
        assert_eq!(
            security.poll_notice(),
            Some(SecurityNotice::UserConfirmation {
                addr: PEER,
                numeric_value: 123_456,
            })
        );

        security.confirm_user_confirmation(PEER, true).unwrap();
        assert_eq!(
            security.pop_action(),
            Some(SecurityAction::ReplyUserConfirmation {
                addr: PEER,
                accept: true,
            })
        );
        // The prompt is answered once; a stale second answer is refused.
        assert_eq!(
            security.confirm_user_confirmation(PEER, false),
            Err(Error::NotFound)
        );
    }

    #[test]
    fn a_deferred_passkey_is_entered_by_the_application() {
        let mut security = manager();
        let mut policy = security.policy();
        policy.passkey = PasskeyPolicy::Deferred;
        security.set_policy(policy);

        security.handle_event(&Event::UserPasskeyRequest { addr: PEER });
        assert_eq!(security.pop_action(), None);
        assert_eq!(
            security.poll_notice(),
            Some(SecurityNotice::UserPasskeyRequest { addr: PEER })
        );

        security
            .enter_passkey(PEER, Passkey::new(42).unwrap())
            .unwrap();
        assert_eq!(
            security.pop_action(),
            Some(SecurityAction::ReplyPasskey {
                addr: PEER,
                passkey: Passkey::new(42).unwrap(),
            })
        );
        assert_eq!(
            security.enter_passkey(PEER, Passkey::new(42).unwrap()),
            Err(Error::NotFound)
        );
    }

    #[test]
    fn a_confirmation_is_not_answered_by_a_passkey_prompt() {
        let mut security = manager();
        let mut policy = security.policy();
        policy.user_confirmation = UserConfirmationPolicy::Deferred;
        security.set_policy(policy);

        security.handle_event(&Event::UserConfirmationRequest {
            addr: PEER,
            numeric_value: 1,
        });

        // The pending prompt is a confirmation, so a passkey answer is refused
        // and the confirmation remains answerable.
        assert_eq!(
            security.enter_passkey(PEER, Passkey::new(1).unwrap()),
            Err(Error::NotFound)
        );
        security.confirm_user_confirmation(PEER, false).unwrap();
        assert_eq!(
            security.pop_action(),
            Some(SecurityAction::ReplyUserConfirmation {
                addr: PEER,
                accept: false,
            })
        );
    }

    #[test]
    fn rejecting_pairing_declines_a_deferred_prompt() {
        let mut security = manager();
        let mut policy = security.policy();
        policy.passkey = PasskeyPolicy::Deferred;
        security.set_policy(policy);

        security.handle_event(&Event::UserPasskeyRequest { addr: PEER });
        security.reject_pairing(PEER, IoCapabilityNegativeReplyReason::PIN_OR_KEY_MISSING);
        assert_eq!(
            security.pop_action(),
            Some(SecurityAction::Reject {
                addr: PEER,
                reason: IoCapabilityNegativeReplyReason::PIN_OR_KEY_MISSING,
            })
        );

        // The declined prompt can no longer be answered with a passkey.
        assert_eq!(
            security.enter_passkey(PEER, Passkey::new(1).unwrap()),
            Err(Error::NotFound)
        );
    }

    #[test]
    fn link_key_requests_without_a_stored_key_are_rejected() {
        let mut security = manager();

        security.handle_event(&Event::LinkKeyRequest {
            addr: PEER,
            remote_supports_ssp: None,
        });
        assert_eq!(
            security.pop_action(),
            Some(SecurityAction::RejectLinkKey {
                addr: PEER,
                require_mitm: false,
            })
        );

        let key = LinkKey::new([0x5a; 16]);
        security.handle_event(&Event::LinkKeyNotification {
            handle: None,
            addr: PEER,
            key,
            key_type: LinkKeyType::AuthenticatedCombination,
            bonded: true,
            security: SecurityState::NONE,
        });
        assert_eq!(
            security.link_key(PEER),
            Some(StoredLinkKey::with_type(
                PEER,
                key,
                LinkKeyType::AuthenticatedCombination
            ))
        );

        security.handle_event(&Event::LinkKeyRequest {
            addr: PEER,
            remote_supports_ssp: None,
        });
        assert_eq!(
            security.pop_action(),
            Some(SecurityAction::ReplyLinkKey {
                addr: PEER,
                key,
                key_type: Some(LinkKeyType::AuthenticatedCombination),
            })
        );
    }

    #[test]
    fn clearing_stored_keys_forces_a_new_pairing() {
        let mut security = manager();
        let key = LinkKey::new([0x5a; 16]);
        security
            .store_link_key(StoredLinkKey::new(PEER, key))
            .unwrap();
        security.clear_link_key();
        assert_eq!(security.link_key(PEER), None);

        security.handle_event(&Event::LinkKeyRequest {
            addr: PEER,
            remote_supports_ssp: None,
        });
        assert_eq!(
            security.pop_action(),
            Some(SecurityAction::RejectLinkKey {
                addr: PEER,
                require_mitm: false,
            })
        );
    }

    #[test]
    fn authenticated_link_key_meets_level_three() {
        let mut security = manager().with_level(SecurityLevel::Level3);
        let key = LinkKey::new([0x5a; 16]);
        security.handle_event(&Event::LinkKeyNotification {
            handle: None,
            addr: PEER,
            key,
            key_type: LinkKeyType::AuthenticatedCombination,
            bonded: true,
            security: SecurityState::NONE,
        });
        assert_eq!(
            security.link_key(PEER).and_then(|entry| entry.key_type),
            Some(LinkKeyType::AuthenticatedCombination)
        );

        security.handle_event(&Event::LinkKeyRequest {
            addr: PEER,
            remote_supports_ssp: None,
        });
        assert_eq!(
            security.pop_action(),
            Some(SecurityAction::ReplyLinkKey {
                addr: PEER,
                key,
                key_type: Some(LinkKeyType::AuthenticatedCombination),
            })
        );
    }

    #[test]
    fn unauthenticated_link_key_fails_level_three_but_meets_level_two() {
        let key = LinkKey::new([0x6b; 16]);
        let mut strict = manager().with_level(SecurityLevel::Level3);
        strict.handle_event(&Event::LinkKeyNotification {
            handle: None,
            addr: PEER,
            key,
            key_type: LinkKeyType::UnauthenticatedCombination,
            bonded: true,
            security: SecurityState::NONE,
        });
        strict.handle_event(&Event::LinkKeyRequest {
            addr: PEER,
            remote_supports_ssp: None,
        });
        assert_eq!(
            strict.pop_action(),
            Some(SecurityAction::RejectLinkKey {
                addr: PEER,
                require_mitm: true,
            })
        );

        let mut relaxed = manager().with_level(SecurityLevel::Level2);
        relaxed.handle_event(&Event::LinkKeyNotification {
            handle: None,
            addr: PEER,
            key,
            key_type: LinkKeyType::UnauthenticatedCombination,
            bonded: true,
            security: SecurityState::NONE,
        });
        relaxed.handle_event(&Event::LinkKeyRequest {
            addr: PEER,
            remote_supports_ssp: None,
        });
        assert_eq!(
            relaxed.pop_action(),
            Some(SecurityAction::ReplyLinkKey {
                addr: PEER,
                key,
                key_type: Some(LinkKeyType::UnauthenticatedCombination),
            })
        );
    }

    #[test]
    fn legacy_combination_link_key_fails_level_two_for_ssp_peers() {
        let mut security = manager().with_level(SecurityLevel::Level2);
        security.handle_event(&Event::LinkKeyNotification {
            handle: None,
            addr: PEER,
            key: LinkKey::new([0x7c; 16]),
            key_type: LinkKeyType::Combination,
            bonded: true,
            security: SecurityState::NONE,
        });

        for remote_supports_ssp in [None, Some(true)] {
            security.handle_event(&Event::LinkKeyRequest {
                addr: PEER,
                remote_supports_ssp,
            });
            assert_eq!(
                security.pop_action(),
                Some(SecurityAction::RejectLinkKey {
                    addr: PEER,
                    require_mitm: false,
                })
            );
        }
    }

    #[test]
    fn legacy_combination_link_key_meets_level_two_and_three_for_legacy_peers() {
        // Table 5.8's non-SSP column requires a Combination key for Levels 2
        // and 3.
        for level in [SecurityLevel::Level2, SecurityLevel::Level3] {
            let mut security = manager().with_level(level);
            let key = LinkKey::new([0x7d; 16]);
            security.handle_event(&Event::LinkKeyNotification {
                handle: None,
                addr: PEER,
                key,
                key_type: LinkKeyType::Combination,
                bonded: true,
                security: SecurityState::NONE,
            });

            security.handle_event(&Event::LinkKeyRequest {
                addr: PEER,
                remote_supports_ssp: Some(false),
            });
            assert_eq!(
                security.pop_action(),
                Some(SecurityAction::ReplyLinkKey {
                    addr: PEER,
                    key,
                    key_type: Some(LinkKeyType::Combination),
                })
            );
        }
    }

    #[test]
    fn unknown_link_key_type_fails_a_requirement_it_cannot_prove() {
        let key = LinkKey::new([0x8d; 16]);
        let mut strict = manager().with_level(SecurityLevel::Level2);
        strict
            .store_link_key(StoredLinkKey::new(PEER, key))
            .unwrap();
        assert_eq!(strict.link_key(PEER).and_then(|entry| entry.key_type), None);
        strict.handle_event(&Event::LinkKeyRequest {
            addr: PEER,
            remote_supports_ssp: None,
        });
        assert_eq!(
            strict.pop_action(),
            Some(SecurityAction::RejectLinkKey {
                addr: PEER,
                require_mitm: false,
            })
        );

        // Level 1 does not constrain the key type, so an unranked key is used.
        let mut relaxed = manager().with_level(SecurityLevel::Level1);
        relaxed
            .store_link_key(StoredLinkKey::new(PEER, key))
            .unwrap();
        relaxed.handle_event(&Event::LinkKeyRequest {
            addr: PEER,
            remote_supports_ssp: None,
        });
        assert_eq!(
            relaxed.pop_action(),
            Some(SecurityAction::ReplyLinkKey {
                addr: PEER,
                key,
                key_type: None,
            })
        );
    }

    #[test]
    fn a_per_service_requirement_raises_the_link_key_level() {
        let mut security = manager();
        let key = LinkKey::new([0x9e; 16]);
        security.handle_event(&Event::LinkKeyNotification {
            handle: None,
            addr: PEER,
            key,
            key_type: LinkKeyType::UnauthenticatedCombination,
            bonded: true,
            security: SecurityState::NONE,
        });
        security.handle_event(&Event::SecurityRequired {
            handle: handle(),
            addr: PEER,
            psm: 0x0019,
            requirements: SecurityRequirements::at_level(SecurityLevel::Level3),
        });

        security.handle_event(&Event::LinkKeyRequest {
            addr: PEER,
            remote_supports_ssp: None,
        });
        assert_eq!(
            security.pop_action(),
            Some(SecurityAction::RejectLinkKey {
                addr: PEER,
                require_mitm: true,
            })
        );
    }

    #[test]
    fn forgetting_one_key_keeps_another() {
        const OTHER: BdAddr = BdAddr::new([0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);
        let mut security = manager();
        let key = LinkKey::new([0x5a; 16]);
        security
            .store_link_key(StoredLinkKey::new(PEER, key))
            .unwrap();

        security.forget(OTHER);
        assert_eq!(security.link_key(PEER), Some(StoredLinkKey::new(PEER, key)));

        security.forget(PEER);
        assert_eq!(security.link_key(PEER), None);
    }

    #[test]
    fn two_peers_keep_independent_keys_and_requests_use_each_entry() {
        const OTHER: BdAddr = BdAddr::new([0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);
        let mut security = manager();
        let first = LinkKey::new([0x31; 16]);
        let second = LinkKey::new([0x32; 16]);

        for (addr, key) in [(PEER, first), (OTHER, second)] {
            security.handle_event(&Event::LinkKeyNotification {
                handle: None,
                addr,
                key,
                key_type: LinkKeyType::AuthenticatedCombination,
                bonded: true,
                security: SecurityState::NONE,
            });
        }

        assert_eq!(security.link_keys().count(), 2);
        assert_eq!(
            security.link_key(PEER),
            Some(StoredLinkKey::with_type(
                PEER,
                first,
                LinkKeyType::AuthenticatedCombination
            ))
        );
        assert_eq!(
            security.link_key(OTHER),
            Some(StoredLinkKey::with_type(
                OTHER,
                second,
                LinkKeyType::AuthenticatedCombination
            ))
        );

        security.handle_event(&Event::LinkKeyRequest {
            addr: PEER,
            remote_supports_ssp: None,
        });
        assert_eq!(
            security.pop_action(),
            Some(SecurityAction::ReplyLinkKey {
                addr: PEER,
                key: first,
                key_type: Some(LinkKeyType::AuthenticatedCombination),
            })
        );
        security.handle_event(&Event::LinkKeyRequest {
            addr: OTHER,
            remote_supports_ssp: None,
        });
        assert_eq!(
            security.pop_action(),
            Some(SecurityAction::ReplyLinkKey {
                addr: OTHER,
                key: second,
                key_type: Some(LinkKeyType::AuthenticatedCombination),
            })
        );
    }

    #[test]
    fn re_pairing_replaces_only_that_peer_key() {
        const OTHER: BdAddr = BdAddr::new([0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f]);
        let mut security = manager();
        let first = LinkKey::new([0x41; 16]);
        let other = LinkKey::new([0x42; 16]);
        let replacement = LinkKey::new([0x43; 16]);
        security
            .store_link_key(StoredLinkKey::with_type(
                PEER,
                first,
                LinkKeyType::Combination,
            ))
            .unwrap();
        security
            .store_link_key(StoredLinkKey::with_type(
                OTHER,
                other,
                LinkKeyType::AuthenticatedCombination,
            ))
            .unwrap();

        security.handle_event(&Event::LinkKeyNotification {
            handle: None,
            addr: PEER,
            key: replacement,
            key_type: LinkKeyType::AuthenticatedCombination,
            bonded: true,
            security: SecurityState::NONE,
        });

        assert_eq!(security.link_keys().count(), 2);
        assert_eq!(
            security.link_key(PEER),
            Some(StoredLinkKey::with_type(
                PEER,
                replacement,
                LinkKeyType::AuthenticatedCombination
            ))
        );
        assert_eq!(
            security.link_key(PEER).and_then(|entry| entry.key_type),
            Some(LinkKeyType::AuthenticatedCombination)
        );
        assert_eq!(
            security.link_key(OTHER),
            Some(StoredLinkKey::with_type(
                OTHER,
                other,
                LinkKeyType::AuthenticatedCombination
            ))
        );
    }

    #[test]
    fn changed_combination_key_keeps_the_peer_previous_type() {
        let mut security = manager();
        let first = LinkKey::new([0x51; 16]);
        let changed = LinkKey::new([0x52; 16]);
        security.handle_event(&Event::LinkKeyNotification {
            handle: None,
            addr: PEER,
            key: first,
            key_type: LinkKeyType::AuthenticatedCombination,
            bonded: true,
            security: SecurityState::NONE,
        });

        security.handle_event(&Event::LinkKeyNotification {
            handle: None,
            addr: PEER,
            key: changed,
            key_type: LinkKeyType::ChangedCombination,
            bonded: true,
            security: SecurityState::NONE,
        });

        assert_eq!(
            security.link_key(PEER),
            Some(StoredLinkKey::with_type(
                PEER,
                changed,
                LinkKeyType::AuthenticatedCombination
            ))
        );
        assert_eq!(
            security.link_key(PEER).and_then(|entry| entry.key_type),
            Some(LinkKeyType::AuthenticatedCombination)
        );
    }

    #[test]
    fn clearing_removes_every_peer_key() {
        const OTHER: BdAddr = BdAddr::new([0x11, 0x12, 0x13, 0x14, 0x15, 0x16]);
        let mut security = manager();
        security
            .store_link_key(StoredLinkKey::new(PEER, LinkKey::new([0x61; 16])))
            .unwrap();
        security
            .store_link_key(StoredLinkKey::new(OTHER, LinkKey::new([0x62; 16])))
            .unwrap();
        assert_eq!(security.link_keys().count(), 2);

        security.clear_link_key();

        assert_eq!(security.link_keys().count(), 0);
        assert_eq!(security.link_key(PEER), None);
        assert_eq!(security.link_key(OTHER), None);
    }

    #[test]
    fn a_full_store_evicts_the_least_recently_used_peer() {
        let addrs: [BdAddr; MAX_STORED_LINK_KEYS] =
            core::array::from_fn(|index| BdAddr::new([index as u8, 0xa0, 0, 0, 0, 0]));
        let mut security = manager();
        for (index, addr) in addrs.iter().enumerate() {
            security
                .store_link_key(StoredLinkKey::new(
                    *addr,
                    LinkKey::new([index as u8 + 1; 16]),
                ))
                .unwrap();
        }
        assert_eq!(security.link_keys().count(), MAX_STORED_LINK_KEYS);

        // Refreshing an entry moves it to the most-recently used end, so the
        // next eviction falls on the entry that is now the oldest.
        let refreshed = LinkKey::new([0xee; 16]);
        security
            .store_link_key(StoredLinkKey::with_type(
                addrs[0],
                refreshed,
                LinkKeyType::AuthenticatedCombination,
            ))
            .unwrap();

        const NEW: BdAddr = BdAddr::new([0xff, 0, 0, 0, 0, 0]);
        let new_key = LinkKey::new([0xdd; 16]);
        security
            .store_link_key(StoredLinkKey::new(NEW, new_key))
            .unwrap();

        assert_eq!(security.link_keys().count(), MAX_STORED_LINK_KEYS);
        assert_eq!(
            security.link_key(addrs[0]),
            Some(StoredLinkKey::with_type(
                addrs[0],
                refreshed,
                LinkKeyType::AuthenticatedCombination
            ))
        );
        assert_eq!(
            security.link_key(addrs[1]),
            None,
            "the least-recently used peer is evicted"
        );
        assert_eq!(
            security.link_key(NEW),
            Some(StoredLinkKey::new(NEW, new_key))
        );
    }

    #[test]
    fn a_non_bonded_key_is_evicted_before_a_bonded_one() {
        let mut security = manager();
        for index in 0..(MAX_STORED_LINK_KEYS as u8 - 1) {
            security
                .store_link_key(StoredLinkKey::with_type(
                    BdAddr::new([index; 6]),
                    LinkKey::new([index + 1; 16]),
                    LinkKeyType::AuthenticatedCombination,
                ))
                .unwrap();
        }
        let transient_addr = BdAddr::new([0xee; 6]);
        security
            .store_link_key(
                StoredLinkKey::new(transient_addr, LinkKey::new([0xee; 16])).with_bonded(false),
            )
            .unwrap();
        let newcomer = BdAddr::new([0xff; 6]);
        security
            .store_link_key(StoredLinkKey::with_type(
                newcomer,
                LinkKey::new([0xff; 16]),
                LinkKeyType::AuthenticatedCombination,
            ))
            .unwrap();

        assert_eq!(security.link_key(transient_addr), None);
        assert!(security.link_key(BdAddr::new([0; 6])).is_some());
        assert!(security.link_key(newcomer).is_some());
    }

    #[test]
    fn reset_keeps_stored_link_keys() {
        let mut security = manager();
        let key = LinkKey::new([0x11; 16]);
        security.handle_event(&Event::LinkKeyNotification {
            handle: None,
            addr: PEER,
            key,
            key_type: LinkKeyType::AuthenticatedCombination,
            bonded: true,
            security: SecurityState::NONE,
        });

        security.on_connected(handle());
        security.reset();
        assert_eq!(
            security.link_key(PEER),
            Some(StoredLinkKey::with_type(
                PEER,
                key,
                LinkKeyType::AuthenticatedCombination
            ))
        );
    }

    #[test]
    fn authentication_failures_back_off_exponentially_per_peer() {
        use bt_core::addr::Role;

        let handle = handle();
        let mut security = manager();
        security.on_connected(handle);
        security.handle_event(&Event::Connected {
            handle,
            addr: PEER,
            role: Role::Central,
            encryption: EncryptionEnabled::Off,
        });
        assert_eq!(security.addr, Some(PEER));

        security.handle_event(&Event::AuthenticationComplete {
            handle: Some(handle),
            addr: PEER,
            status: Status::AUTHENTICATION_FAILURE,
            security: SecurityState::NONE,
        });
        security.update_auth_backoff(Instant::ZERO);
        assert!(!security.auth_retry_allowed(Instant::from_micros(999_999), PEER));
        assert!(security.auth_retry_allowed(Instant::from_micros(1_000_000), PEER));

        security.on_connected(handle);
        security.handle_event(&Event::AuthenticationComplete {
            handle: Some(handle),
            addr: PEER,
            status: Status::AUTHENTICATION_FAILURE,
            security: SecurityState::NONE,
        });
        security.update_auth_backoff(Instant::from_micros(1_000_000));
        assert!(!security.auth_retry_allowed(Instant::from_micros(2_999_999), PEER));
        assert!(security.auth_retry_allowed(Instant::from_micros(3_000_000), PEER));

        // Another peer is unaffected by this peer's backoff.
        let other = BdAddr::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        assert!(security.auth_retry_allowed(Instant::ZERO, other));

        // A successful authentication clears the failure history.
        security.handle_event(&Event::AuthenticationComplete {
            handle: Some(handle),
            addr: PEER,
            status: Status::SUCCESS,
            security: level_two_state(),
        });
        assert!(security.auth_retry_allowed(Instant::ZERO, PEER));
    }

    #[test]
    fn auth_failure_backoff_decays_after_an_idle_period() {
        use bt_core::addr::Role;

        let handle = handle();
        let mut security = manager();
        security.on_connected(handle);
        security.handle_event(&Event::Connected {
            handle,
            addr: PEER,
            role: Role::Central,
            encryption: EncryptionEnabled::Off,
        });
        security.handle_event(&Event::AuthenticationComplete {
            handle: Some(handle),
            addr: PEER,
            status: Status::AUTHENTICATION_FAILURE,
            security: SecurityState::NONE,
        });
        security.update_auth_backoff(Instant::ZERO);
        assert!(!security.auth_retry_allowed(Instant::ZERO, PEER));

        let idle = Instant::ZERO.wrapping_add(AUTH_FAILURE_IDLE_RESET);
        security.update_auth_backoff(idle);
        assert!(security.auth_retry_allowed(idle, PEER));
    }

    #[test]
    fn authentication_failure_notifies_and_disconnects_after_three_attempts() {
        let handle = handle();
        let mut security = manager();
        security.on_connected(handle);
        assert_eq!(security.stage(), SecurityStage::Authenticating);

        for attempt in 0..MAX_AUTH_FAILURE_ATTEMPTS {
            if attempt > 0 {
                security.retry_authentication().unwrap();
            }
            security.handle_event(&Event::AuthenticationComplete {
                handle: Some(handle),
                addr: PEER,
                status: Status::AUTHENTICATION_FAILURE,
                security: SecurityState::NONE,
            });
            assert!(security.failed());
            if attempt + 1 < MAX_AUTH_FAILURE_ATTEMPTS {
                assert_eq!(security.pop_action(), None);
            }
        }
        assert_eq!(
            security.pop_action(),
            Some(SecurityAction::Disconnect {
                handle,
                reason: DisconnectReason::AUTHENTICATION_FAILURE,
            })
        );
    }

    #[test]
    fn duplicate_failure_completions_count_as_one_attempt() {
        let handle = handle();
        let mut security = manager();
        security.on_connected(handle);

        // `Simple Pairing Complete` and `Authentication Complete` can both
        // report the same failed attempt.
        security.handle_event(&Event::SimplePairingComplete {
            handle: Some(handle),
            addr: PEER,
            status: Status::AUTHENTICATION_FAILURE,
            security: SecurityState::NONE,
        });
        security.handle_event(&Event::AuthenticationComplete {
            handle: Some(handle),
            addr: PEER,
            status: Status::AUTHENTICATION_FAILURE,
            security: SecurityState::NONE,
        });
        assert_eq!(security.authentication_failure_count(PEER), 1);
    }

    #[test]
    fn reinitiate_policy_retries_only_non_bonded_failures() {
        let handle = handle();
        let policy = SecurityPolicy {
            authentication_failure: AuthenticationFailurePolicy::Reinitiate,
            ..SecurityPolicy::default()
        };

        let mut security = SecurityManager::with_policy(policy);
        security.on_connected(handle);
        security.handle_event(&Event::AuthenticationComplete {
            handle: Some(handle),
            addr: PEER,
            status: Status::AUTHENTICATION_FAILURE,
            security: SecurityState::NONE,
        });
        assert!(security.failed());
        assert!(security.reinitiate_authentication);
        assert_eq!(security.pop_action(), None);

        // A bonded peer is only reported, never retried automatically.
        let mut bonded = SecurityManager::with_policy(policy);
        bonded
            .store_link_key(StoredLinkKey::with_type(
                PEER,
                LinkKey::new([0x5a; 16]),
                LinkKeyType::AuthenticatedCombination,
            ))
            .unwrap();
        bonded.on_connected(handle);
        bonded.handle_event(&Event::AuthenticationComplete {
            handle: Some(handle),
            addr: PEER,
            status: Status::AUTHENTICATION_FAILURE,
            security: SecurityState::NONE,
        });
        assert!(bonded.failed());
        assert!(!bonded.reinitiate_authentication);
    }

    #[test]
    fn zero_link_keys_are_rejected_by_the_store_and_notification() {
        let mut security = manager();
        let zero = LinkKey::new([0; 16]);
        assert_eq!(
            security.store_link_key(StoredLinkKey::new(PEER, zero)),
            Err(Error::InvalidParameter)
        );
        assert!(security.link_key(PEER).is_none());

        security.handle_event(&Event::LinkKeyNotification {
            handle: Some(handle()),
            addr: PEER,
            key: zero,
            key_type: LinkKeyType::AuthenticatedCombination,
            bonded: true,
            security: SecurityState::NONE,
        });
        assert!(security.link_key(PEER).is_none());
        assert_eq!(security.poll_notice(), None);
    }

    #[test]
    fn non_retryable_action_failures_are_reported_as_notices() {
        let now = Instant::ZERO;
        let handle = handle();
        let mut security = manager();
        let mut stack = crate::DefaultHost::new(crate::HostConfig::default());
        security.on_connected(handle);
        security.handle_event(&Event::LinkKeyRequest {
            addr: PEER,
            remote_supports_ssp: None,
        });
        assert_eq!(
            security.poll_notice(),
            Some(SecurityNotice::LinkKeyRequest { addr: PEER })
        );
        // The uninitialized host rejects the reply with `NotInitialized`.
        security.service(now, &mut stack);
        assert!(matches!(
            security.poll_notice(),
            Some(SecurityNotice::ActionFailed {
                addr: Some(addr),
                action: SecurityAction::RejectLinkKey { .. },
                error: Error::NotInitialized,
            }) if addr == PEER
        ));
    }

    #[test]
    fn prompt_expiry_clears_a_deferred_interaction() {
        let policy = SecurityPolicy {
            user_confirmation: UserConfirmationPolicy::Deferred,
            passkey: PasskeyPolicy::Deferred,
            ..SecurityPolicy::default()
        };
        let mut security = SecurityManager::with_policy(policy);

        security.handle_event(&Event::UserConfirmationRequest {
            addr: PEER,
            numeric_value: 123_456,
        });
        security.handle_event(&Event::SecurityReplyFailed {
            addr: PEER,
            kind: SecurityRequestKind::UserConfirmation,
            status: Status::HOST_TIMEOUT,
            prompt_available: false,
        });
        assert_eq!(
            security.confirm_user_confirmation(PEER, true),
            Err(Error::NotFound)
        );
        assert!(matches!(
            security.poll_notice(),
            Some(SecurityNotice::UserConfirmation { .. })
        ));
        assert!(matches!(
            security.poll_notice(),
            Some(SecurityNotice::ReplyFailed {
                prompt_available: false,
                ..
            })
        ));

        security.handle_event(&Event::UserPasskeyRequest { addr: PEER });
        security.handle_event(&Event::SecurityReplyFailed {
            addr: PEER,
            kind: SecurityRequestKind::UserPasskey,
            status: Status::HOST_TIMEOUT,
            prompt_available: false,
        });
        assert_eq!(
            security.enter_passkey(PEER, Passkey::new(42).unwrap()),
            Err(Error::NotFound)
        );
    }

    #[test]
    fn failed_key_size_query_fails_closed_instead_of_waiting_in_encrypting() {
        let handle = handle();
        let mut security = manager();
        security.on_connected(handle);
        security.handle_event(&Event::AuthenticationComplete {
            handle: Some(handle),
            addr: PEER,
            status: Status::SUCCESS,
            security: level_two_state(),
        });
        assert_eq!(security.stage(), SecurityStage::Encrypting);

        security.handle_event(&Event::EncryptionChanged {
            handle,
            status: Status::INSUFFICIENT_SECURITY,
            encryption: EncryptionEnabled::OnAesCcm,
            key_size: None,
            security: level_two_encrypted_state(0),
        });
        assert_eq!(security.stage(), SecurityStage::Failed);
        assert!(!security.is_ready());

        // A later successful size report lets the link become ready again.
        security.handle_event(&Event::EncryptionChanged {
            handle,
            status: Status::SUCCESS,
            encryption: EncryptionEnabled::OnAesCcm,
            key_size: Some(16),
            security: level_two_encrypted_state(16),
        });
        assert_eq!(security.stage(), SecurityStage::Ready);
        assert!(security.is_ready());
    }

    #[test]
    fn per_peer_requirements_do_not_leak_to_other_addresses() {
        use bt_core::addr::Role;
        const OTHER: BdAddr = BdAddr::new([0x01, 0x02, 0x03, 0x04, 0x05, 0x06]);
        let handle = handle();
        let mut security = manager().with_level(SecurityLevel::Level2);
        security.handle_event(&Event::Connected {
            handle,
            addr: PEER,
            role: Role::Central,
            encryption: EncryptionEnabled::Off,
        });
        security.handle_event(&Event::SecurityRequired {
            handle,
            addr: PEER,
            psm: 0x0019,
            requirements: SecurityRequirements::at_level(SecurityLevel::Level3),
        });
        let key = LinkKey::new([0x44; 16]);
        for addr in [PEER, OTHER] {
            security
                .store_link_key(StoredLinkKey::with_type(
                    addr,
                    key,
                    LinkKeyType::UnauthenticatedCombination,
                ))
                .unwrap();
        }

        // The tracked peer's Level 3 requirement rejects its weak key.
        security.handle_event(&Event::LinkKeyRequest {
            addr: PEER,
            remote_supports_ssp: None,
        });
        assert_eq!(
            security.pop_action(),
            Some(SecurityAction::RejectLinkKey {
                addr: PEER,
                require_mitm: true,
            })
        );
        // Another peer keeps the configured Level 2 policy and is accepted.
        security.handle_event(&Event::LinkKeyRequest {
            addr: OTHER,
            remote_supports_ssp: None,
        });
        assert_eq!(
            security.pop_action(),
            Some(SecurityAction::ReplyLinkKey {
                addr: OTHER,
                key,
                key_type: Some(LinkKeyType::UnauthenticatedCombination),
            })
        );
    }

    #[test]
    fn link_key_notification_refreshes_tracked_security_state() {
        let handle = handle();
        let mut security = manager().with_level(SecurityLevel::Level3);
        security.on_connected(handle);
        let strong = SecurityState {
            authenticated: true,
            encryption: EncryptionEnabled::OnAesCcm,
            mitm_protected: true,
            key_size: 16,
            bonded: true,
            key_type: Some(LinkKeyType::AuthenticatedCombination),
            remote_supports_ssp: None,
        };
        security.handle_event(&Event::AuthenticationComplete {
            handle: Some(handle),
            addr: PEER,
            status: Status::SUCCESS,
            security: strong,
        });
        assert!(security.is_ready());

        // A controller-initiated changed key downgrades the link.
        let weak = SecurityState {
            mitm_protected: false,
            key_type: Some(LinkKeyType::UnauthenticatedCombination),
            ..strong
        };
        security.handle_event(&Event::LinkKeyNotification {
            handle: Some(handle),
            addr: PEER,
            key: LinkKey::new([0x22; 16]),
            key_type: LinkKeyType::ChangedCombination,
            bonded: true,
            security: weak,
        });
        assert!(security.failed());
        assert!(!security.is_ready());

        // A later authenticated key upgrades it again.
        security.handle_event(&Event::LinkKeyNotification {
            handle: Some(handle),
            addr: PEER,
            key: LinkKey::new([0x33; 16]),
            key_type: LinkKeyType::AuthenticatedCombination,
            bonded: true,
            security: strong,
        });
        assert!(security.is_ready());
    }

    #[test]
    fn disconnect_clears_the_link_state_and_keeps_stored_keys() {
        let handle = handle();
        let mut security = manager();
        let key = LinkKey::new([0x11; 16]);
        security.handle_event(&Event::LinkKeyNotification {
            handle: None,
            addr: PEER,
            key,
            key_type: LinkKeyType::AuthenticatedCombination,
            bonded: true,
            security: SecurityState::NONE,
        });
        security.on_connected(handle);
        security.handle_event(&Event::AuthenticationComplete {
            handle: Some(handle),
            addr: PEER,
            status: Status::SUCCESS,
            security: SecurityState::NONE,
        });
        assert_eq!(security.stage(), SecurityStage::Encrypting);

        // A different link dropping must not disturb the tracked procedure.
        security.handle_event(&Event::Disconnected {
            handle: ConnHandle::new(2).unwrap(),
            addr: PEER,
            reason: Status::REMOTE_USER_TERMINATED_CONNECTION,
        });
        assert_eq!(security.handle(), Some(handle));
        assert_eq!(security.stage(), SecurityStage::Encrypting);

        security.handle_event(&Event::Disconnected {
            handle,
            addr: PEER,
            reason: Status::REMOTE_USER_TERMINATED_CONNECTION,
        });
        assert_eq!(security.handle(), None);
        assert_eq!(security.stage(), SecurityStage::Idle);
        assert!(!security.is_authenticated_unencrypted());
        assert_eq!(
            security.link_key(PEER),
            Some(StoredLinkKey::with_type(
                PEER,
                key,
                LinkKeyType::AuthenticatedCombination
            ))
        );
    }

    #[test]
    fn authentication_complete_for_an_unrelated_handle_is_ignored() {
        let handle = handle();
        let mut security = manager();
        security.on_connected(handle);

        security.handle_event(&Event::AuthenticationComplete {
            handle: Some(ConnHandle::new(2).unwrap()),
            addr: PEER,
            status: Status::AUTHENTICATION_FAILURE,
            security: SecurityState::NONE,
        });
        assert_eq!(security.handle(), Some(handle));
        assert_eq!(security.stage(), SecurityStage::Authenticating);
        assert!(!security.failed());
        assert_eq!(security.pop_action(), None);
        assert_eq!(security.poll_notice(), None);

        // An unknown link cannot be attributed to the tracked one either.
        security.handle_event(&Event::AuthenticationComplete {
            handle: None,
            addr: PEER,
            status: Status::SUCCESS,
            security: SecurityState::NONE,
        });
        assert_eq!(security.stage(), SecurityStage::Authenticating);
        assert_eq!(security.poll_notice(), None);
    }

    #[test]
    fn encryption_change_for_an_unrelated_handle_is_ignored() {
        let handle = handle();
        let mut security = manager();
        security.on_connected(handle);
        security.handle_event(&Event::AuthenticationComplete {
            handle: Some(handle),
            addr: PEER,
            status: Status::SUCCESS,
            security: SecurityState::NONE,
        });
        while security.poll_notice().is_some() {}

        security.handle_event(&Event::EncryptionChanged {
            handle: ConnHandle::new(2).unwrap(),
            status: Status::SUCCESS,
            encryption: EncryptionEnabled::OnAesCcm,
            key_size: Some(16),
            security: SecurityState::NONE,
        });

        assert_eq!(security.stage(), SecurityStage::Encrypting);
        assert!(!security.is_ready());
        assert_eq!(security.poll_notice(), None);
    }

    #[test]
    fn unencrypted_links_are_not_ready_at_the_default_level() {
        let handle = handle();
        let mut security = manager();
        assert_eq!(security.level(), SecurityLevel::Level2);
        security.on_connected(handle);
        security.handle_event(&Event::AuthenticationComplete {
            handle: Some(handle),
            addr: PEER,
            status: Status::SUCCESS,
            security: level_two_state(),
        });
        assert_eq!(security.stage(), SecurityStage::Encrypting);
        while security.poll_notice().is_some() {}

        security.handle_event(&Event::EncryptionChanged {
            handle,
            status: Status::SUCCESS,
            encryption: EncryptionEnabled::Off,
            key_size: None,
            security: level_two_state(),
        });
        assert_eq!(
            security.poll_notice(),
            Some(SecurityNotice::EncryptionChanged {
                handle,
                status: Status::SUCCESS,
                encryption: EncryptionEnabled::Off,
                key_size: None,
            })
        );
        assert_eq!(security.stage(), SecurityStage::Authenticated);
        assert!(!security.is_ready());
        assert!(security.is_authenticated_unencrypted());
        assert_eq!(
            security.poll_notice(),
            Some(SecurityNotice::AuthenticatedUnencrypted {
                handle,
                ready: false,
            })
        );
    }

    #[test]
    fn level_zero_connection_does_not_start_authentication() {
        let mut security = manager().with_level(SecurityLevel::Level0);
        security.on_connected(handle());

        assert_eq!(security.stage(), SecurityStage::Ready);
        assert!(security.is_ready());
    }

    #[test]
    fn level_zero_links_become_ready_without_encryption() {
        let handle = handle();
        let mut security = manager().with_level(SecurityLevel::Level0);
        security.on_connected(handle);
        security.handle_event(&Event::AuthenticationComplete {
            handle: Some(handle),
            addr: PEER,
            status: Status::SUCCESS,
            security: SecurityState {
                authenticated: true,
                ..SecurityState::NONE
            },
        });

        // Level 0 does not wait for an encryption procedure.
        assert_eq!(security.stage(), SecurityStage::Ready);
        assert!(security.is_ready());
        assert!(security.is_authenticated_unencrypted());
        assert_eq!(
            security.poll_notice(),
            Some(SecurityNotice::AuthenticationComplete {
                handle: Some(handle),
                addr: PEER,
                status: Status::SUCCESS,
            })
        );
        // The link was already ready on connect, so the authentication event
        // does not repeat the derived plaintext-ready notice.
        assert_eq!(security.poll_notice(), None);
    }

    #[test]
    fn encrypted_links_are_ready() {
        let handle = handle();
        let mut security = manager();
        security.on_connected(handle);
        security.handle_event(&Event::AuthenticationComplete {
            handle: Some(handle),
            addr: PEER,
            status: Status::SUCCESS,
            security: level_two_state(),
        });
        security.handle_event(&Event::EncryptionChanged {
            handle,
            status: Status::SUCCESS,
            encryption: EncryptionEnabled::OnAesCcm,
            key_size: Some(16),
            security: level_two_encrypted_state(16),
        });

        assert_eq!(security.stage(), SecurityStage::Ready);
        assert!(security.is_ready());
        assert!(!security.is_authenticated_unencrypted());
        assert_eq!(
            security.poll_notice(),
            Some(SecurityNotice::AuthenticationComplete {
                handle: Some(handle),
                addr: PEER,
                status: Status::SUCCESS,
            })
        );
        assert_eq!(
            security.poll_notice(),
            Some(SecurityNotice::EncryptionChanged {
                handle,
                status: Status::SUCCESS,
                encryption: EncryptionEnabled::OnAesCcm,
                key_size: Some(16),
            })
        );
        assert_eq!(security.poll_notice(), None);
    }

    #[test]
    fn losing_encryption_requires_a_retry_before_ready() {
        let handle = handle();
        let mut security = manager();
        security.on_connected(handle);
        security.handle_event(&Event::AuthenticationComplete {
            handle: Some(handle),
            addr: PEER,
            status: Status::SUCCESS,
            security: level_two_state(),
        });
        security.handle_event(&Event::EncryptionChanged {
            handle,
            status: Status::SUCCESS,
            encryption: EncryptionEnabled::OnAesCcm,
            key_size: Some(16),
            security: level_two_encrypted_state(16),
        });
        assert!(security.is_ready());
        while security.poll_notice().is_some() {}

        // A peer-triggered disable must not leave the manager claiming that a
        // plaintext link is ready for profile traffic.
        security.handle_event(&Event::EncryptionChanged {
            handle,
            status: Status::SUCCESS,
            encryption: EncryptionEnabled::Off,
            key_size: None,
            security: level_two_state(),
        });
        assert_eq!(security.stage(), SecurityStage::Authenticated);
        assert!(!security.is_ready());
        assert_eq!(
            security.poll_notice(),
            Some(SecurityNotice::EncryptionChanged {
                handle,
                status: Status::SUCCESS,
                encryption: EncryptionEnabled::Off,
                key_size: None,
            })
        );
        assert_eq!(
            security.poll_notice(),
            Some(SecurityNotice::AuthenticatedUnencrypted {
                handle,
                ready: false,
            })
        );
    }

    #[test]
    fn security_required_for_another_link_resets_the_tracked_state() {
        let other = ConnHandle::new(2).unwrap();
        let mut security = manager();
        security.on_connected(handle());
        security.handle_event(&Event::SecurityRequired {
            handle: other,
            addr: PEER,
            psm: 1,
            requirements: SecurityRequirements::authenticated(),
        });

        assert_eq!(security.handle(), Some(other));
        assert_eq!(security.stage(), SecurityStage::Authenticating);
        // The abandoned link's completion is ignored and cannot move the new
        // link to ready.
        security.handle_event(&Event::AuthenticationComplete {
            handle: Some(handle()),
            addr: PEER,
            status: Status::SUCCESS,
            security: level_two_encrypted_state(16),
        });
        assert_eq!(security.stage(), SecurityStage::Authenticating);
        assert_eq!(
            security.poll_notice(),
            Some(SecurityNotice::LinkAbandoned { handle: handle() })
        );
        assert_eq!(
            security.poll_notice(),
            Some(SecurityNotice::SecurityRequired {
                handle: other,
                psm: 1,
                requirements: SecurityRequirements::authenticated(),
            })
        );
    }

    #[test]
    fn security_required_restarts_an_unsatisfied_stage() {
        let handle = handle();
        let mut security = manager();
        security.on_connected(handle);

        let requirements = SecurityRequirements::encrypted();
        security.handle_event(&Event::SecurityRequired {
            handle,
            addr: PEER,
            psm: 0x0019,
            requirements,
        });
        assert_eq!(security.stage(), SecurityStage::Encrypting);
    }

    #[test]
    fn legacy_combination_key_satisfies_level_three_for_non_ssp_peers() {
        let handle = handle();
        let mut security = manager().with_level(SecurityLevel::Level3);
        security.on_connected(handle);
        security.handle_event(&Event::AuthenticationComplete {
            handle: Some(handle),
            addr: PEER,
            status: Status::SUCCESS,
            security: SecurityState {
                authenticated: true,
                encryption: EncryptionEnabled::OnAesCcm,
                key_size: 16,
                bonded: true,
                key_type: Some(LinkKeyType::Combination),
                remote_supports_ssp: Some(false),
                ..SecurityState::NONE
            },
        });
        assert!(security.is_ready());

        // The same legacy key cannot prove Level 3 when the peer supports SSP.
        let mut security = manager().with_level(SecurityLevel::Level3);
        security.on_connected(handle);
        security.handle_event(&Event::AuthenticationComplete {
            handle: Some(handle),
            addr: PEER,
            status: Status::SUCCESS,
            security: SecurityState {
                authenticated: true,
                encryption: EncryptionEnabled::OnAesCcm,
                key_size: 16,
                bonded: true,
                key_type: Some(LinkKeyType::Combination),
                remote_supports_ssp: Some(true),
                ..SecurityState::NONE
            },
        });
        assert!(security.failed());
    }

    #[test]
    fn level_three_is_not_ready_after_a_just_works_pairing() {
        let handle = handle();
        let mut security = manager().with_level(SecurityLevel::Level3);
        security.on_connected(handle);

        // A Just Works key is authenticated at the HCI level but not
        // MITM-protected, and its key type is only unauthenticated.
        let just_works = SecurityState {
            authenticated: true,
            key_type: Some(LinkKeyType::UnauthenticatedCombination),
            ..SecurityState::NONE
        };
        security.handle_event(&Event::AuthenticationComplete {
            handle: Some(handle),
            addr: PEER,
            status: Status::SUCCESS,
            security: just_works,
        });
        security.handle_event(&Event::EncryptionChanged {
            handle,
            status: Status::SUCCESS,
            encryption: EncryptionEnabled::OnAesCcm,
            key_size: Some(16),
            security: SecurityState {
                encryption: EncryptionEnabled::OnAesCcm,
                key_size: 16,
                ..just_works
            },
        });

        assert!(
            !security.is_ready(),
            "a Just Works key cannot prove Level 3"
        );
        assert!(security.failed());
    }

    #[test]
    fn level_four_requires_an_authenticated_p256_key_and_128_bit_encryption() {
        let handle = handle();
        let mut security = manager().with_level(SecurityLevel::Level4);
        security.on_connected(handle);

        // An authenticated SSP (non-P256) key over a 56-bit link only proves
        // Level 3, so it must not satisfy Level 4.
        let weak = SecurityState {
            authenticated: true,
            encryption: EncryptionEnabled::OnAesCcm,
            mitm_protected: true,
            key_size: 7,
            bonded: true,
            key_type: Some(LinkKeyType::AuthenticatedCombination),
            remote_supports_ssp: None,
        };
        security.handle_event(&Event::AuthenticationComplete {
            handle: Some(handle),
            addr: PEER,
            status: Status::SUCCESS,
            security: weak,
        });
        assert!(!security.is_ready());
        assert!(security.failed());

        // An authenticated P-256 key over a 128-bit link proves Level 4.
        let mut strong = manager().with_level(SecurityLevel::Level4);
        strong.on_connected(handle);
        let strong_state = SecurityState {
            key_size: 16,
            key_type: Some(LinkKeyType::AuthenticatedCombinationP256),
            ..weak
        };
        strong.handle_event(&Event::AuthenticationComplete {
            handle: Some(handle),
            addr: PEER,
            status: Status::SUCCESS,
            security: strong_state,
        });
        assert!(strong.is_ready());

        // Legacy E0 encryption cannot prove Level 4 even with a P-256 key and a
        // 128-bit key size: §5.2.2.8 requires FIPS-approved algorithms there.
        let mut e0 = manager().with_level(SecurityLevel::Level4);
        e0.on_connected(handle);
        let e0_state = SecurityState {
            encryption: EncryptionEnabled::OnE0,
            ..strong_state
        };
        e0.handle_event(&Event::AuthenticationComplete {
            handle: Some(handle),
            addr: PEER,
            status: Status::SUCCESS,
            security: e0_state,
        });
        assert!(!e0.is_ready());
        assert!(e0.failed());
    }

    #[test]
    fn readiness_derives_mitm_protection_from_an_authenticated_key_type() {
        let handle = handle();
        let mut security = manager().with_level(SecurityLevel::Level3);
        security.on_connected(handle);

        // The event carries an authenticated key type but a stale false MITM
        // flag; the manager must derive the MITM property from the key type.
        security.handle_event(&Event::AuthenticationComplete {
            handle: Some(handle),
            addr: PEER,
            status: Status::SUCCESS,
            security: SecurityState {
                authenticated: true,
                encryption: EncryptionEnabled::OnAesCcm,
                key_size: 16,
                bonded: true,
                key_type: Some(LinkKeyType::AuthenticatedCombination),
                ..SecurityState::NONE
            },
        });
        assert!(security.is_ready());

        // Conversely a weaker key clears a stale true MITM flag.
        let mut security = manager().with_level(SecurityLevel::Level3);
        security.on_connected(handle);
        security.handle_event(&Event::AuthenticationComplete {
            handle: Some(handle),
            addr: PEER,
            status: Status::SUCCESS,
            security: SecurityState {
                authenticated: true,
                encryption: EncryptionEnabled::OnAesCcm,
                mitm_protected: true,
                key_size: 16,
                bonded: true,
                key_type: Some(LinkKeyType::UnauthenticatedCombination),
                ..SecurityState::NONE
            },
        });
        assert!(security.failed());
    }

    #[test]
    fn readiness_uses_the_stored_key_type_when_a_bond_is_reused() {
        let handle = handle();
        let key = LinkKey::new([0xa1; 16]);
        let mut security = manager().with_level(SecurityLevel::Level3);
        security
            .store_link_key(StoredLinkKey::with_type(
                PEER,
                key,
                LinkKeyType::AuthenticatedCombination,
            ))
            .unwrap();
        security.on_connected(handle);

        // Reusing a bond reports neither the key type nor MITM protection; the
        // manager fills them in from the type it stored for the peer.
        let reused = SecurityState {
            authenticated: true,
            ..SecurityState::NONE
        };
        security.handle_event(&Event::AuthenticationComplete {
            handle: Some(handle),
            addr: PEER,
            status: Status::SUCCESS,
            security: reused,
        });
        security.handle_event(&Event::EncryptionChanged {
            handle,
            status: Status::SUCCESS,
            encryption: EncryptionEnabled::OnAesCcm,
            key_size: Some(16),
            security: SecurityState {
                encryption: EncryptionEnabled::OnAesCcm,
                key_size: 16,
                ..reused
            },
        });

        assert!(security.is_ready());
    }

    #[test]
    fn a_per_service_requirement_gates_readiness() {
        let handle = handle();
        let mut security = manager().with_level(SecurityLevel::Level2);
        security.on_connected(handle);

        // A service asks for Level 3 while the link only proved Level 2.
        security.handle_event(&Event::SecurityRequired {
            handle,
            addr: PEER,
            psm: 0x0019,
            requirements: SecurityRequirements::at_level(SecurityLevel::Level3),
        });
        let level_two = SecurityState {
            authenticated: true,
            encryption: EncryptionEnabled::OnAesCcm,
            key_size: 16,
            bonded: true,
            key_type: Some(LinkKeyType::UnauthenticatedCombination),
            ..SecurityState::NONE
        };
        security.handle_event(&Event::EncryptionChanged {
            handle,
            status: Status::SUCCESS,
            encryption: EncryptionEnabled::OnAesCcm,
            key_size: Some(16),
            security: level_two,
        });

        assert!(!security.is_ready());
        assert!(security.failed());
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

    #[test]
    fn security_actions_and_policy_redact_passkeys_in_debug() {
        let action = SecurityAction::ReplyPasskey {
            addr: PEER,
            passkey: Passkey::new(987_654).unwrap(),
        };
        let text = format!("{action:?}");
        assert!(!text.contains("987654"), "{text}");
        assert!(text.contains("***"), "{text}");

        let policy = SecurityPolicy {
            passkey: PasskeyPolicy::Fixed(Passkey::new(987_654).unwrap()),
            ..SecurityPolicy::default()
        };
        let text = format!("{policy:?}");
        assert!(!text.contains("987654"), "{text}");
        assert!(text.contains("***"), "{text}");

        let manager = SecurityManager::with_policy(policy);
        let text = format!("{manager:?}");
        assert!(!text.contains("987654"), "{text}");
        assert!(text.contains("***"), "{text}");
    }
}
