//! Application glue shared by the embassy adapter examples.
//!
//! The examples use the same action/event adapters as the simulated and live
//! harnesses in `bt-classic-tests`, so they demonstrate the intended profile
//! integration rather than a second implementation.

#![allow(dead_code)]

use std::collections::VecDeque;

use bt_classic_core::{
    BdAddr, ConnHandle, DefaultStack, Event, Instant, IoCapabilities, LinkKey, StackConfig, Status,
};

use bt_hci::transport::{PacketToController, PacketToHost, Transport as HciTransport};

/// The RFCOMM PSM used by the HFP and HSP examples.
pub const RFCOMM_PSM: u16 = 0x0003;

/// Parses `AA:BB:CC:DD:EE:FF` (or twelve hex digits) into an HCI-order address.
pub fn parse_addr(text: &str) -> Option<BdAddr> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| byte.is_ascii_hexdigit())
        .collect();
    if digits.len() != 12 {
        return None;
    }

    let mut conventional = [0u8; 6];
    for (index, chunk) in digits.chunks(2).enumerate() {
        let high = (chunk[0] as char).to_digit(16)? as u8;
        let low = (chunk[1] as char).to_digit(16)? as u8;
        conventional[index] = (high << 4) | low;
    }
    conventional.reverse();
    Some(BdAddr::new(conventional))
}

/// Base stack configuration shared by the examples.
pub fn stack_config(name: &str) -> StackConfig {
    StackConfig {
        local_name: name.try_into().unwrap_or_default(),
        ..StackConfig::default()
    }
}

/// An HCI transport wrapper that logs packets when `BT_TRACE` is set.
///
/// The raw bytes make controller problems visible: a command that is written
/// with no matching inbound packet means the adapter is not answering.
pub struct Traced<T> {
    inner: T,
    enabled: bool,
}

impl<T> Traced<T> {
    /// Wraps `inner` and logs traffic when `BT_TRACE` is set.
    pub fn new(inner: T) -> Self {
        Self {
            inner,
            enabled: std::env::var_os("BT_TRACE").is_some(),
        }
    }
}

impl<T: embedded_io::ErrorType> embedded_io::ErrorType for Traced<T> {
    type Error = T::Error;
}

impl<T: HciTransport> HciTransport for Traced<T> {
    async fn read<'a, P: PacketToHost<'a>>(&self, rx: &'a mut [u8]) -> Result<P, Self::Error> {
        let packet = self.inner.read::<P>(rx).await?;
        if self.enabled {
            println!("hci rx packet");
        }
        Ok(packet)
    }

    async fn write<P: PacketToController>(&self, tx: &P) -> Result<(), Self::Error> {
        if self.enabled {
            let mut bytes = Vec::new();
            let _ = tx.write_hci(&mut bytes);
            println!("hci tx {:?}: {bytes:02x?}", P::KIND);
        }
        self.inner.write(tx).await
    }
}

/// The link-security phase before a profile may start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SecurityStage {
    /// No link is connected.
    Idle,
    /// Authentication/SSP is in progress.
    Authenticating,
    /// Authentication completed and encryption is being enabled.
    Encrypting,
    /// The link is authenticated (and normally encrypted); the profile may start.
    Ready,
    /// Security failed; the profile will not start on this link.
    Failed,
}

/// A reply queued from `handle_event` for application in `service`.
#[derive(Clone, Copy, Debug)]
enum SecurityReply {
    IoCapability(BdAddr),
    UserConfirmation(BdAddr),
    LinkKey(BdAddr),
    PinCode(BdAddr),
    UserPasskey(BdAddr),
}

/// Returns whether a security request can be retried on a later service pass.
fn retryable(error: bt_classic_core::Error) -> bool {
    matches!(
        error,
        bt_classic_core::Error::WouldBlock | bt_classic_core::Error::NoResources
    )
}

pub fn earlier_deadline(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
    match (a, b) {
        (Some(a), Some(b)) => Some(if Instant::reached(b, a) { a } else { b }),
        (a, b) => a.or(b),
    }
}

/// Link-security handling shared by the example applications.
///
/// Applications forward every core event to [`Self::handle_event`], call
/// [`Self::on_connected`]/[`Self::reset`] from the connection lifecycle, apply
/// queued replies and drive authentication/encryption from their service pass
/// with [`Self::apply_replies`] and [`Self::drive`], and start their profile
/// once [`Self::is_ready`] returns true.
///
/// SSP prompts are answered with a NoInputNoOutput policy (Just Works); legacy
/// pairing uses the configured PIN.
pub struct LinkSecurity {
    stage: SecurityStage,
    failed: bool,
    handle: Option<ConnHandle>,
    authentication_requested: bool,
    encryption_requested: bool,
    authenticated: bool,
    replies: VecDeque<SecurityReply>,
    link_key: Option<(BdAddr, LinkKey)>,
    pin: Vec<u8>,
    pending_disconnect: Option<(ConnHandle, Status)>,
}

impl LinkSecurity {
    /// Creates idle security state, reading the legacy PIN from `pin_var`
    /// (default `0000`).
    pub fn from_env(pin_var: &str) -> Self {
        Self {
            stage: SecurityStage::Idle,
            failed: false,
            handle: None,
            authentication_requested: false,
            encryption_requested: false,
            authenticated: false,
            replies: VecDeque::new(),
            link_key: None,
            pin: std::env::var(pin_var)
                .map(|value| value.into_bytes())
                .unwrap_or_else(|_| b"0000".to_vec()),
            pending_disconnect: None,
        }
    }

    /// Starts authenticating a freshly connected link.
    pub fn on_connected(&mut self, handle: ConnHandle) {
        self.reset();
        self.handle = Some(handle);
        self.stage = SecurityStage::Authenticating;
    }

    /// Clears all per-link security state.
    pub fn reset(&mut self) {
        self.stage = SecurityStage::Idle;
        self.failed = false;
        self.handle = None;
        self.authentication_requested = false;
        self.encryption_requested = false;
        self.authenticated = false;
        self.replies.clear();
        self.pending_disconnect = None;
    }

    /// Returns the connected link handle, if any.
    pub fn handle(&self) -> Option<ConnHandle> {
        self.handle
    }

    /// Returns whether the link is authenticated and ready for a profile.
    pub fn is_ready(&self) -> bool {
        self.stage == SecurityStage::Ready
    }

    /// Returns whether authentication failed on the current link.
    pub fn failed(&self) -> bool {
        self.failed
    }

    /// Handles a link-security core event.
    ///
    /// Returns `true` when the event was a security event and the application
    /// need not inspect it further.
    pub fn handle_event(&mut self, event: &Event<'_>) -> bool {
        match event {
            Event::LinkKeyRequest { addr } => {
                println!("link key requested for {addr}");
                self.replies.push_back(SecurityReply::LinkKey(*addr));
            }
            Event::LinkKeyNotification {
                addr,
                key,
                key_type,
            } => {
                println!("link key generated for {addr} ({key_type:?}), stored for this session");
                self.link_key = Some((*addr, *key));
            }
            Event::IoCapabilityRequest { addr } => {
                self.replies.push_back(SecurityReply::IoCapability(*addr));
            }
            Event::UserConfirmationRequest {
                addr,
                numeric_value,
            } => {
                println!("confirm pairing with {addr} (value {:06})", *numeric_value);
                self.replies
                    .push_back(SecurityReply::UserConfirmation(*addr));
            }
            Event::UserPasskeyRequest { addr } => {
                println!("peer requested a passkey for {addr}; rejecting (NoInputNoOutput)");
                self.replies.push_back(SecurityReply::UserPasskey(*addr));
            }
            Event::UserPasskeyNotification { addr, passkey } => {
                println!("enter passkey {:06} on {addr}", *passkey);
            }
            Event::PinCodeRequest { addr } => {
                println!("legacy PIN requested by {addr}; using the configured PIN");
                self.replies.push_back(SecurityReply::PinCode(*addr));
            }
            Event::AuthenticationComplete {
                handle,
                addr,
                status,
            } => {
                println!("authentication complete for {addr}: {status:?}");
                if let Some(handle) = *handle {
                    self.handle = Some(handle);
                }
                if status.is_success() {
                    self.authenticated = true;
                    self.authentication_requested = false;
                    self.stage = SecurityStage::Encrypting;
                } else {
                    self.authenticated = false;
                    self.failed = true;
                    self.stage = SecurityStage::Failed;
                    if let Some(handle) = self.handle {
                        self.pending_disconnect = Some((handle, Status::AUTHENTICATION_FAILURE));
                    }
                }
            }
            Event::EncryptionChanged {
                enabled, key_size, ..
            } => {
                println!(
                    "encryption {} (key size {key_size})",
                    if *enabled { "enabled" } else { "disabled" }
                );
                if *enabled {
                    if self.authenticated {
                        self.encryption_requested = false;
                        self.stage = SecurityStage::Ready;
                    }
                } else if self.authenticated {
                    println!("warning: link is not encrypted; the peer may reject the profile");
                    self.stage = SecurityStage::Ready;
                }
            }
            Event::SecurityRequired {
                handle,
                psm,
                requirements,
            } => {
                println!("security required on {handle:?} for PSM {psm:#06x}: {requirements:?}");
                self.handle = Some(*handle);
                if requirements.authentication && !self.authenticated {
                    self.stage = SecurityStage::Authenticating;
                    self.authentication_requested = false;
                } else if requirements.encryption {
                    self.stage = SecurityStage::Encrypting;
                    self.encryption_requested = false;
                }
            }
            _ => return false,
        }
        true
    }

    /// Applies replies queued by [`Self::handle_event`]. Replies that cannot be
    /// sent because the command queue is busy are retried on the next pass.
    pub fn apply_replies(&mut self, stack: &mut DefaultStack) {
        while let Some(reply) = self.replies.pop_front() {
            let result = match reply {
                SecurityReply::IoCapability(addr) => {
                    stack.reply_io_capability(addr, IoCapabilities::NoInputNoOutput)
                }
                SecurityReply::UserConfirmation(addr) => stack.reply_user_confirmation(addr, true),
                SecurityReply::LinkKey(addr) => match self.link_key {
                    Some((known_addr, key)) if known_addr == addr => {
                        stack.reply_link_key(addr, &key)
                    }
                    // No stored key for this peer: reject so the controller
                    // falls back to Secure Simple Pairing.
                    _ => stack.reject_pairing(addr, Status::PIN_OR_KEY_MISSING),
                },
                SecurityReply::PinCode(addr) => stack.reply_pin(addr, &self.pin),
                SecurityReply::UserPasskey(addr) => {
                    stack.reject_pairing(addr, Status::PIN_OR_KEY_MISSING)
                }
            };
            if let Err(error) = result {
                if retryable(error) {
                    // The command queue is full. Keep this reply at the front
                    // and retry after the in-flight command completes.
                    self.replies.push_front(reply);
                    break;
                }
                println!("security reply failed: {error:?}");
            }
        }
    }

    /// Requests authentication and encryption for the connected link.
    pub fn drive(&mut self, now: Instant, stack: &mut DefaultStack) {
        if let Some((handle, reason)) = self.pending_disconnect.take() {
            let _ = stack.disconnect(handle, reason);
            return;
        }

        let Some(handle) = self.handle else {
            return;
        };

        match self.stage {
            SecurityStage::Authenticating if !self.authentication_requested => {
                match stack.authenticate(now, handle) {
                    Ok(()) => {
                        self.authentication_requested = true;
                        println!("authenticating the link");
                    }
                    Err(error) if retryable(error) => {}
                    Err(error) => {
                        println!("authentication request failed: {error:?}");
                        self.stage = SecurityStage::Failed;
                    }
                }
            }
            SecurityStage::Encrypting if !self.encryption_requested => {
                if stack.security(handle).is_some_and(|state| state.encrypted) {
                    println!("link is encrypted");
                    self.stage = SecurityStage::Ready;
                } else {
                    match stack.encrypt(now, handle, true) {
                        Ok(()) => {
                            self.encryption_requested = true;
                            println!("enabling link encryption");
                        }
                        Err(error) if retryable(error) => {}
                        Err(error) => {
                            println!("encryption request failed: {error:?}; continuing without it");
                            self.stage = SecurityStage::Ready;
                        }
                    }
                }
            }
            _ => {}
        }
    }
}
