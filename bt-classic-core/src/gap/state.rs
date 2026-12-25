//! Bounded GAP state: inquiry/connection procedures, the connection table, and
//! the device cache.

use bt_core::collections::Vec;

use crate::{
    gap::ConnectionInfo, gap::DEVICE_NAME_MAX, gap::DeviceInfo, gap::RemoteFeatures,
    gap::RemoteVersion, gap::SecurityState,
};
use bt_core::addr::{
    AuthenticationRequirements, BdAddr, ClassOfDevice, ConnHandle, IoCapabilities, OobDataPresent,
    Role,
};
use bt_core::time::Instant;
use bt_core::{Eir, MAX_EIR_LEN};

/// Default maximum number of cached devices.
///
/// A [`crate::Host`] can override this with its `MAX_DEVICES` parameter, but the
/// value must stay at or below 32 because event pinning uses a `u32` bitmask.
pub(crate) const DEFAULT_MAX_DEVICES: usize = 16;

/// Maximum number of security requests awaiting an application reply.
pub(crate) const MAX_PENDING_SECURITY: usize = 8;

/// Maximum length of a raw remote-name result, in octets.
const MAX_REMOTE_NAME_LEN: usize = 248;

/// The state of the inquiry procedure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum InquiryState {
    /// No inquiry is active.
    Idle,
    /// An inquiry is active; `deadline` is its host-side safety deadline.
    Active {
        /// Safety deadline for the inquiry.
        deadline: Instant,
    },
    /// The host reported a timeout and queued `Inquiry Cancel` to stop the
    /// controller. A new inquiry is refused until that command resolves, and a
    /// late `Inquiry Complete` ends the state without emitting a second event.
    Stopping,
}

impl InquiryState {
    /// Returns whether the inquiry procedure is open for results/completion.
    #[must_use]
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Active { .. })
    }
}

/// An outbound connection procedure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PendingConnect {
    /// Remote address.
    pub addr: BdAddr,
    /// Whether the `Create Connection` command allowed a setup-time role
    /// switch (`Allow_Role_Switch`, Vol 4 Part E §7.1.5).
    ///
    /// The resulting role is only known after `Role Discovery` when this is
    /// true; a link created with the flag clear is definitively Central.
    pub allow_role_switch: bool,
    /// Current role reported by a `Role Change` event that raced ahead of
    /// `Connection Complete`.
    pub observed_role: Option<Role>,
    /// Host-side safety deadline.
    pub deadline: Instant,
}

/// The decision state of an incoming ACL connection request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IncomingState {
    /// The request awaits an application `accept_connection` or
    /// `reject_connection` decision.
    Pending,
    /// `Accept Connection Request` was queued with the requested local role and
    /// the link awaits `Connection Complete`.
    Accepted {
        /// Local role requested in `Accept Connection Request`.
        role: Role,
    },
}

impl IncomingState {
    /// Returns the requested local role once the request has been accepted.
    #[must_use]
    pub const fn accepted_role(self) -> Option<Role> {
        match self {
            Self::Pending => None,
            Self::Accepted { role } => Some(role),
        }
    }
}

/// An incoming connection request awaiting an application decision or
/// completion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PendingIncoming {
    /// Remote address.
    pub addr: BdAddr,
    /// Remote Class of Device.
    pub class_of_device: ClassOfDevice,
    /// Whether the request is undecided or already accepted.
    pub state: IncomingState,
    /// Current role reported by a `Role Change` event that raced ahead of
    /// `Connection Complete`.
    pub observed_role: Option<Role>,
    /// Host-side safety deadline.
    pub deadline: Instant,
}

/// An outstanding remote name request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PendingRemoteName {
    /// Remote address.
    pub addr: BdAddr,
    /// Host-side safety deadline.
    pub deadline: Instant,
    /// Whether the application requested cancellation.
    ///
    /// The entry is kept until the controller sends the mandatory
    /// `Remote Name Request Complete` event, so a completion that races the
    /// cancel is not lost (Vol 4 Part E §7.1.20).
    pub cancelled: bool,
}

/// The most recent remote-name result.
pub(crate) struct RemoteNameResult {
    name: Vec<u8, MAX_REMOTE_NAME_LEN>,
}

impl RemoteNameResult {
    const fn new() -> Self {
        Self { name: Vec::new() }
    }

    pub fn clear(&mut self) {
        self.name.clear();
    }

    pub fn set(&mut self, name: &[u8]) {
        self.name.clear();
        let len = name.len().min(MAX_REMOTE_NAME_LEN);
        // The destination has exactly `MAX_REMOTE_NAME_LEN` capacity.
        let _ = self.name.extend_from_slice(&name[..len]);
    }

    /// Returns the UTF-8 name (when valid and non-empty) and the raw bytes.
    #[must_use]
    pub fn view(&self) -> (Option<&str>, &[u8]) {
        let raw = self.name.as_slice();
        (
            core::str::from_utf8(raw)
                .ok()
                .filter(|name| !name.is_empty()),
            raw,
        )
    }
}

/// A security procedure running on an established connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SecurityProcedure {
    /// `Authentication Requested` is outstanding.
    Authenticate {
        /// Host-side safety deadline.
        deadline: Instant,
    },
    /// The controller refused `Authentication Requested` with `Command
    /// Disallowed` because the peer is already authenticating the link.
    ///
    /// No authentication command of the host is outstanding. The procedure
    /// waits for the controller to report the peer-initiated completion, and
    /// the same deadline bounds the wait.
    AwaitPeerAuthentication {
        /// Host-side safety deadline.
        deadline: Instant,
    },
    /// `Set Connection Encryption` is outstanding.
    Encrypt {
        /// Requested encryption state.
        enable: bool,
        /// Host-side safety deadline.
        deadline: Instant,
    },
}

impl SecurityProcedure {
    #[must_use]
    pub const fn deadline(self) -> Instant {
        match self {
            Self::Authenticate { deadline }
            | Self::AwaitPeerAuthentication { deadline }
            | Self::Encrypt { deadline, .. } => deadline,
        }
    }
}

/// The kind of controller security request awaiting an application reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum SecurityRequestKind {
    /// `Link Key Request`.
    LinkKey,
    /// `PIN Code Request`.
    PinCode,
    /// `IO Capability Request`.
    IoCapability,
    /// `User Confirmation Request`.
    UserConfirmation,
    /// `User Passkey Request`.
    UserPasskey,
    /// `Remote OOB Data Request`.
    RemoteOobData,
}

/// A controller security request awaiting an application reply.
///
/// The host must answer before the remote Link Manager gives up on the LMP
/// response, so each entry carries a host-side deadline. A prompt the
/// application never answers is dropped once the deadline is reached instead
/// of lingering for the life of the link.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PendingSecurityRequest {
    pub addr: BdAddr,
    pub kind: SecurityRequestKind,
    pub deadline: Instant,
}

/// A pairing prompt held while the application decides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PendingPairing {
    pub addr: BdAddr,
    pub kind: SecurityRequestKind,
}

/// A stage of the post-connection link information procedure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LinkInfoStage {
    /// `Read Remote Supported Features`.
    Features,
    /// `Read Remote Extended Features` for a page.
    ExtendedFeatures {
        /// Feature page number.
        page: u8,
    },
    /// `Read Remote Version Information`.
    Version,
}

/// Highest LMP feature page defined by the specification.
///
/// Feature pages 0, 1 and 2 carry bits 0-63, 64-127 and 128-191 respectively
/// ([Vol 2] Part C §3.3, Tables 3.2-3.4).
pub(crate) const MAX_FEATURE_PAGE: u8 = 2;

/// An established ACL connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Connection {
    pub handle: ConnHandle,
    pub addr: BdAddr,
    pub role: Role,
    pub encryption_enabled: bool,
    pub security: SecurityState,
    pub security_procedure: Option<SecurityProcedure>,
    /// The application authorized pairing on this link.
    ///
    /// Set by [`crate::Host::accept_pairing`]; cleared when the link is
    /// released, so the next connection asks for a decision again.
    pub pairing_authorized: bool,
    /// Local IO capability advertised for the current pairing attempt, when
    /// known. The association model must be derived from the capability that
    /// was actually sent, which can differ from the configured default when
    /// the application answers `IO Capability Request` itself.
    pub local_io_capability: Option<IoCapabilities>,
    /// Authentication requirements advertised for the current pairing attempt,
    /// when known.
    ///
    /// Kept for the whole pairing attempt because the host must verify the
    /// resulting link key against the requirements it actually reported (Vol 3
    /// Part C §5.2.2.6), even after a one-shot MITM override has been consumed.
    pub local_authentication_requirements: Option<AuthenticationRequirements>,
    /// OOB data present flags advertised for the current pairing attempt,
    /// when known.
    pub local_oob_data_present: Option<OobDataPresent>,
    /// Peer IO capability from `IO Capability Response`, normalized to a
    /// defined BR/EDR value (`0x00`..=`0x03`); reserved values are recorded as
    /// `NoInputNoOutput`.
    pub remote_io_capability: Option<u8>,
    /// Whether the peer reported OOB authentication data present.
    ///
    /// Vol 4 Part E §7.7.41 defines only `0x01` as "OOB authentication data
    /// from remote device present" for BR/EDR; reserved values are recorded as
    /// not present.
    pub remote_oob_data_present: bool,
    pub remote_authentication_requirements: AuthenticationRequirements,
    /// Whether a failed pairing with OOB data in use still owes the mandatory
    /// in-band re-initiation (Vol 3 Part C §5.2.2.7).
    pub oob_reinitiate: bool,
    pub features: Option<[u8; 8]>,
    /// Feature pages 0-2 from `Read Remote Extended Features`, indexed by
    /// page number. Page 0 duplicates [`Self::features`].
    pub extended_features: [Option<[u8; 8]>; MAX_FEATURE_PAGE as usize + 1],
    /// Highest feature page the peer reports it implements.
    pub max_feature_page: u8,
    pub version: Option<RemoteVersion>,
    pub link_info: Option<LinkInfoStage>,
    pub disconnecting: bool,
    /// Deadline for the `Disconnection Complete` event once the controller has
    /// accepted a `Disconnect` for this link.
    ///
    /// `Disconnect` uses the two-event model: the controller answers with
    /// `Command Status` and later sends the completion event (Vol 4 Part E
    /// §4.4). The command deadline only covers the status, so this bounds the
    /// wait for the completion. `None` while no completion is outstanding.
    pub disconnect_deadline: Option<Instant>,
    /// ACL fragments outstanding on this connection according to the
    /// controller's completed-packet reports.
    pub outstanding_acl: u16,
    /// Inbound ACL packets whose controller-to-host buffers have not been
    /// returned yet. A `Host Number Of Completed Packets` command drains this.
    pub host_completions: u16,
    /// Link supervision timeout the controller confirmed for this link, in
    /// 0.625 ms baseband slots.
    ///
    /// `None` until a `Write Link Supervision Timeout` for the link succeeds;
    /// a rejected or timed-out write leaves the previous value in place.
    pub link_supervision_timeout: Option<u16>,
}

/// LMP feature bit 63 (`Extended features`) in page 0, byte 7, bit 7.
const LMP_EXTENDED_FEATURES: u8 = 0x80;

impl Connection {
    /// Returns whether the peer advertised the LMP extended features bit.
    ///
    /// `Read Remote Extended Features` is only available when the remote
    /// device implements extended features (Vol 4 Part E §7.1.22). The bit
    /// lives in page 0, so it is available once `Read Remote Supported
    /// Features` succeeds.
    #[must_use]
    pub fn supports_extended_features(&self) -> bool {
        self.features
            .is_some_and(|page0| page0[7] & LMP_EXTENDED_FEATURES != 0)
    }

    /// Returns whether the peer supports Secure Simple Pairing, or `None` when
    /// its remote feature pages are not available yet.
    ///
    /// Vol 3 Part C §5.2.2.8 determines the peer's support from the Secure
    /// Simple Pairing (Host Support) feature bit, which is feature page 1 bit
    /// 0 (Vol 2 Part C §3.3). A device without the extended features bit in
    /// page 0 cannot expose page 1, so it does not support SSP.
    #[must_use]
    pub fn remote_ssp_supported(&self) -> Option<bool> {
        let page0 = self.features?;
        if page0[7] & LMP_EXTENDED_FEATURES == 0 {
            return Some(false);
        }
        // Once extended page 0 is read, a peer that reports no higher page
        // cannot expose the host-support bit in page 1.
        if self.extended_features[0].is_some() && self.max_feature_page == 0 {
            return Some(false);
        }
        let page1 = self.extended_features[1]?;
        Some(page1[0] & 0x01 != 0)
    }

    /// Clears the Secure Simple Pairing parameters recorded for the current
    /// pairing attempt.
    pub fn clear_pairing_attempt(&mut self) {
        self.local_io_capability = None;
        self.local_authentication_requirements = None;
        self.local_oob_data_present = None;
        self.remote_io_capability = None;
        self.remote_oob_data_present = false;
        self.remote_authentication_requirements = AuthenticationRequirements::NONE;
    }

    /// Returns whether Secure Simple Pairing was attempted on this link.
    #[must_use]
    pub fn ssp_attempted(&self) -> bool {
        self.local_io_capability.is_some()
            || self.local_authentication_requirements.is_some()
            || self.local_oob_data_present.is_some()
            || self.remote_io_capability.is_some()
            || self.remote_oob_data_present
    }

    /// Updates the peer-SSP column of the security snapshot from the remote
    /// feature pages.
    pub fn sync_remote_ssp_support(&mut self) {
        self.security.remote_supports_ssp = self.remote_ssp_supported();
    }

    /// Returns a public snapshot of the connection.
    #[must_use]
    pub fn info(&self) -> ConnectionInfo {
        ConnectionInfo {
            handle: self.handle,
            addr: self.addr,
            role: self.role,
            encryption_enabled: self.encryption_enabled,
            security: self.security,
            features: self.features.map(|page0| RemoteFeatures {
                page0,
                page1: self.extended_features[1],
                page2: self.extended_features[2],
            }),
            version: self.version,
        }
    }
}

/// Where a cached device name came from.
///
/// The declaration order is the merge precedence: a name from a lower origin
/// never replaces one from a higher origin. An empty name from any origin is
/// ignored, so a zero-length tag cannot clear a known name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum NameOrigin {
    /// No name has been stored.
    Empty,
    /// Shortened EIR local-name tag (`0x08`).
    ShortenedEir,
    /// Complete EIR local-name tag (`0x09`).
    CompleteEir,
    /// Full name returned by a Remote Name Request.
    RemoteNameRequest,
}

/// A cached discovery result.
pub(crate) struct DeviceEntry {
    pub addr: BdAddr,
    pub class_of_device: ClassOfDevice,
    pub rssi: Option<i8>,
    pub page_scan_repetition_mode: u8,
    pub clock_offset: u16,
    pub name: Vec<u8, DEVICE_NAME_MAX>,
    pub name_truncated: bool,
    pub name_is_shortened: bool,
    name_origin: NameOrigin,
    pub eir: Vec<u8, MAX_EIR_LEN>,
    pub last_seen: Instant,
}

impl DeviceEntry {
    fn new(addr: BdAddr, last_seen: Instant) -> Self {
        Self {
            addr,
            class_of_device: ClassOfDevice::UNSPECIFIED,
            rssi: None,
            page_scan_repetition_mode: 0,
            clock_offset: 0,
            name: Vec::new(),
            name_truncated: false,
            name_is_shortened: false,
            name_origin: NameOrigin::Empty,
            eir: Vec::new(),
            last_seen,
        }
    }

    /// Stores a name, truncated to the cache capacity.
    ///
    /// Names are merged by [`NameOrigin`] precedence: Remote Name Request >
    /// complete EIR > shortened EIR > empty. A shortened EIR name therefore
    /// never overwrites a full name obtained by a Remote Name Request, and an
    /// empty name (for example a zero-length complete-name tag) is ignored.
    ///
    /// When the input is valid UTF-8 and does not fit, the stored prefix ends
    /// on a character boundary. Invalid UTF-8 is retained as raw bytes so the
    /// application can still inspect it; [`DeviceInfo::name`] is `None` in
    /// that case.
    pub fn set_name(&mut self, bytes: &[u8], origin: NameOrigin) {
        if bytes.is_empty() || origin < self.name_origin {
            return;
        }

        let mut len = bytes.len().min(DEVICE_NAME_MAX);
        if bytes.len() > DEVICE_NAME_MAX && core::str::from_utf8(bytes).is_ok() {
            while len > 0 && core::str::from_utf8(&bytes[..len]).is_err() {
                len -= 1;
            }
        }

        self.name.clear();
        let _ = self.name.extend_from_slice(&bytes[..len]);
        self.name_truncated = bytes.len() > len;
        self.name_is_shortened = origin == NameOrigin::ShortenedEir;
        self.name_origin = origin;
    }

    /// Returns a public view of the cache entry.
    #[must_use]
    pub fn info(&self) -> DeviceInfo<'_> {
        DeviceInfo {
            addr: self.addr,
            class_of_device: self.class_of_device,
            rssi: self.rssi,
            page_scan_repetition_mode: self.page_scan_repetition_mode,
            clock_offset: self.clock_offset,
            name: core::str::from_utf8(&self.name)
                .ok()
                .filter(|name| !name.is_empty()),
            name_truncated: self.name_truncated,
            name_is_shortened: self.name_is_shortened,
            eir: (!self.eir.is_empty()).then(|| Eir::new(&self.eir)),
            last_seen: self.last_seen,
        }
    }
}

/// GAP state owned by a [`crate::Host`].
pub(crate) struct GapState<
    const MAX_CONNECTIONS: usize,
    const MAX_DEVICES: usize = DEFAULT_MAX_DEVICES,
> {
    pub inquiry: InquiryState,
    pub pending_connects: Vec<PendingConnect, MAX_CONNECTIONS>,
    /// Outbound connects the application cancelled whose late `Connection
    /// Complete` is still tolerated.
    ///
    /// The entry keeps the original connect deadline, so the tolerance is
    /// bounded instead of matching an unrelated link from the same address
    /// much later.
    pub cancelled_connects: Vec<PendingConnect, MAX_CONNECTIONS>,
    pub pending_incoming: Vec<PendingIncoming, MAX_CONNECTIONS>,
    pub pending_remote_name: Option<PendingRemoteName>,
    pub remote_name_result: RemoteNameResult,
    pub pending_security: Vec<PendingSecurityRequest, MAX_PENDING_SECURITY>,
    pub pending_pairing: Vec<PendingPairing, MAX_PENDING_SECURITY>,
    pub connections: Vec<Option<Connection>, MAX_CONNECTIONS>,
    pub devices: Vec<Option<DeviceEntry>, MAX_DEVICES>,
}

impl<const MAX_CONNECTIONS: usize, const MAX_DEVICES: usize>
    GapState<MAX_CONNECTIONS, MAX_DEVICES>
{
    #[must_use]
    pub fn new() -> Self {
        // The stack pins cache slots referenced by queued events with a `u32`
        // bitmask, so only the first 32 slots are protected from eviction. A
        // larger cache could reuse a slot while a `DeviceDiscovered` event
        // still refers to it.
        const { assert!(MAX_DEVICES <= 32, "MAX_DEVICES must be at most 32") };
        Self {
            inquiry: InquiryState::Idle,
            pending_connects: Vec::new(),
            cancelled_connects: Vec::new(),
            pending_incoming: Vec::new(),
            pending_remote_name: None,
            remote_name_result: RemoteNameResult::new(),
            pending_security: Vec::new(),
            pending_pairing: Vec::new(),
            connections: Vec::new(),
            devices: Vec::new(),
        }
    }

    // ---- connection table ----

    pub fn connection(&self, handle: ConnHandle) -> Option<&Connection> {
        self.connections
            .iter()
            .flatten()
            .find(|connection| connection.handle == handle)
    }

    pub fn connection_mut(&mut self, handle: ConnHandle) -> Option<&mut Connection> {
        self.connections
            .iter_mut()
            .flatten()
            .find(|connection| connection.handle == handle)
    }

    pub fn connection_by_addr(&self, addr: BdAddr) -> Option<&Connection> {
        self.connections
            .iter()
            .flatten()
            .find(|connection| connection.addr == addr)
    }

    pub fn connection_mut_by_addr(&mut self, addr: BdAddr) -> Option<&mut Connection> {
        self.connections
            .iter_mut()
            .flatten()
            .find(|connection| connection.addr == addr)
    }

    #[must_use]
    pub fn connection_count(&self) -> usize {
        self.connections.iter().flatten().count()
    }

    pub fn insert_connection(&mut self, connection: Connection) -> Option<usize> {
        if let Some(index) = self.connections.iter().position(Option::is_none) {
            self.connections[index] = Some(connection);
            return Some(index);
        }
        if self.connections.len() >= MAX_CONNECTIONS {
            return None;
        }
        let index = self.connections.len();
        self.connections.push(Some(connection)).ok()?;
        Some(index)
    }

    pub fn remove_connection(&mut self, handle: ConnHandle) -> Option<Connection> {
        for slot in &mut self.connections {
            if slot
                .as_ref()
                .is_some_and(|connection| connection.handle == handle)
            {
                return slot.take();
            }
        }
        None
    }

    pub fn connection_infos(&self) -> impl Iterator<Item = ConnectionInfo> + '_ {
        self.connections.iter().flatten().map(Connection::info)
    }

    pub fn connection_info(&self, handle: ConnHandle) -> Option<ConnectionInfo> {
        self.connection(handle).map(Connection::info)
    }

    // ---- pending procedures ----

    pub fn take_pending_connect(&mut self, addr: BdAddr) -> Option<PendingConnect> {
        let index = self
            .pending_connects
            .iter()
            .position(|pending| pending.addr == addr)?;
        Some(self.pending_connects.swap_remove(index))
    }

    pub fn take_pending_incoming(&mut self, addr: BdAddr) -> Option<PendingIncoming> {
        let index = self
            .pending_incoming
            .iter()
            .position(|pending| pending.addr == addr)?;
        Some(self.pending_incoming.swap_remove(index))
    }

    /// Records that an outbound connect was cancelled but its late
    /// `Connection Complete` is still tolerated.
    pub fn note_cancelled_connect(&mut self, pending: PendingConnect) {
        if let Some(existing) = self
            .cancelled_connects
            .iter_mut()
            .find(|cancelled| cancelled.addr == pending.addr)
        {
            existing.deadline = pending.deadline;
        } else {
            let _ = self.cancelled_connects.push(pending);
        }
    }

    pub fn take_cancelled_connect(&mut self, addr: BdAddr) -> Option<PendingConnect> {
        let index = self
            .cancelled_connects
            .iter()
            .position(|cancelled| cancelled.addr == addr)?;
        Some(self.cancelled_connects.swap_remove(index))
    }

    /// Drops cancelled connects whose late-completion window has elapsed.
    pub fn expire_cancelled_connects(&mut self, now: Instant) {
        let mut index = 0;
        while index < self.cancelled_connects.len() {
            if Instant::reached(now, self.cancelled_connects[index].deadline) {
                let _ = self.cancelled_connects.swap_remove(index);
            } else {
                index += 1;
            }
        }
    }

    // ---- security requests ----

    /// Records a controller security request awaiting an application reply.
    ///
    /// A repeated request for the same address and kind replaces the existing
    /// entry, refreshing its deadline. A request of a different kind for the
    /// same address is recorded alongside the existing one, because the
    /// controller can ask a new prompt while an earlier reply is still queued.
    /// The table is bounded and drops the new entry when full.
    pub fn push_security_request(&mut self, request: PendingSecurityRequest) {
        if let Some(existing) = self
            .pending_security
            .iter_mut()
            .find(|pending| pending.addr == request.addr && pending.kind == request.kind)
        {
            *existing = request;
            return;
        }
        let _ = self.pending_security.push(request);
    }

    /// Returns the pending request for `addr` of `kind`, without removing it.
    pub fn security_request(
        &self,
        addr: BdAddr,
        kind: SecurityRequestKind,
    ) -> Option<&PendingSecurityRequest> {
        self.pending_security
            .iter()
            .find(|pending| pending.addr == addr && pending.kind == kind)
    }

    /// Removes and returns the pending request for `addr` of `kind`.
    pub fn take_security_request(
        &mut self,
        addr: BdAddr,
        kind: SecurityRequestKind,
    ) -> Option<PendingSecurityRequest> {
        let index = self
            .pending_security
            .iter()
            .position(|pending| pending.addr == addr && pending.kind == kind)?;
        Some(self.pending_security.swap_remove(index))
    }

    /// Drops pending security requests whose application deadline elapsed and
    /// returns them so the caller can report the expiry.
    ///
    /// A prompt the application never answers must not keep blocking later
    /// prompts for the same peer or consume a table slot indefinitely.
    pub fn expire_security_requests(
        &mut self,
        now: Instant,
    ) -> Vec<PendingSecurityRequest, MAX_PENDING_SECURITY> {
        let mut expired = Vec::new();
        let mut index = 0;
        while index < self.pending_security.len() {
            if Instant::reached(now, self.pending_security[index].deadline) {
                let request = self.pending_security.swap_remove(index);
                let _ = expired.push(request);
            } else {
                index += 1;
            }
        }
        expired
    }

    /// Drops every pending request for `addr` (for example on disconnection).
    pub fn remove_security_requests(&mut self, addr: BdAddr) {
        self.pending_security.retain(|pending| pending.addr != addr);
        self.pending_pairing.retain(|pending| pending.addr != addr);
    }

    /// Records a pairing prompt held for an application decision.
    ///
    /// A repeated prompt for the same address replaces the previous one, since
    /// only the most recent controller prompt is outstanding.
    pub fn push_pending_pairing(&mut self, request: PendingPairing) {
        if let Some(existing) = self
            .pending_pairing
            .iter_mut()
            .find(|pending| pending.addr == request.addr)
        {
            *existing = request;
            return;
        }
        let _ = self.pending_pairing.push(request);
    }

    /// Removes and returns the pairing prompt held for `addr`.
    pub fn take_pending_pairing(&mut self, addr: BdAddr) -> Option<PendingPairing> {
        let index = self
            .pending_pairing
            .iter()
            .position(|pending| pending.addr == addr)?;
        Some(self.pending_pairing.swap_remove(index))
    }

    /// Returns the earliest deadline for a security procedure or a pending
    /// controller prompt.
    pub fn security_deadline(&self) -> Option<Instant> {
        bt_core::earliest(
            self.connections
                .iter()
                .flatten()
                .map(|connection| {
                    connection
                        .security_procedure
                        .map(SecurityProcedure::deadline)
                })
                .chain(
                    self.pending_security
                        .iter()
                        .map(|pending| Some(pending.deadline)),
                ),
        )
    }

    // ---- device cache ----

    pub fn find_device(&self, addr: BdAddr) -> Option<usize> {
        self.devices
            .iter()
            .position(|slot| slot.as_ref().is_some_and(|entry| entry.addr == addr))
    }

    /// Returns the cached page scan repetition mode and clock offset for an
    /// address, ready for `Create Connection` and `Remote Name Request`.
    ///
    /// The clock offset field uses bit 15 as `Clock_Offset_Valid_Flag` (Vol 4
    /// Part E §7.1.5, §7.1.19): a nonzero offset learned during inquiry is
    /// marked valid, while an unknown or zero offset stays clear with
    /// conservative defaults.
    #[must_use]
    pub fn page_scan_info(&self, addr: BdAddr) -> (u8, u16) {
        self.find_device(addr)
            .and_then(|index| self.devices[index].as_ref())
            .map(|entry| {
                let offset = entry.clock_offset & 0x7fff;
                let clock_offset = if offset == 0 { 0 } else { offset | 0x8000 };
                (entry.page_scan_repetition_mode, clock_offset)
            })
            .unwrap_or((0, 0))
    }

    /// Finds an entry for `addr`, creating one if necessary.
    ///
    /// Slots that are referenced by an unconsumed event (`pinned`) are never
    /// evicted. When every slot is pinned, the new result is dropped.
    pub fn find_or_insert_device(
        &mut self,
        addr: BdAddr,
        now: Instant,
        pinned: u32,
    ) -> Option<usize> {
        if let Some(index) = self.find_device(addr) {
            return Some(index);
        }

        let index = self.evictable_slot(pinned)?;
        if index == self.devices.len() {
            self.devices.push(None).ok()?;
        }
        self.devices[index] = Some(DeviceEntry::new(addr, now));
        Some(index)
    }

    fn evictable_slot(&self, pinned: u32) -> Option<usize> {
        let mut candidate: Option<(usize, Instant)> = None;

        for (index, slot) in self.devices.iter().enumerate() {
            if pinned & (1 << index) != 0 {
                continue;
            }

            let Some(entry) = slot else {
                return Some(index);
            };

            let replace = match candidate {
                None => true,
                // `reached(candidate_time, entry_time)` means the candidate
                // time is at or after the entry time, so the entry is older.
                Some((_, candidate_time)) => Instant::reached(candidate_time, entry.last_seen),
            };
            if replace {
                candidate = Some((index, entry.last_seen));
            }
        }

        if self.devices.len() < MAX_DEVICES {
            return Some(self.devices.len());
        }

        candidate.map(|(index, _)| index)
    }

    pub fn device_info(&self, index: usize) -> Option<DeviceInfo<'_>> {
        self.devices
            .get(index)
            .and_then(Option::as_ref)
            .map(DeviceEntry::info)
    }

    pub fn device_infos(&self) -> impl Iterator<Item = DeviceInfo<'_>> + '_ {
        self.devices.iter().flatten().map(DeviceEntry::info)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> GapState<4> {
        GapState::new()
    }

    fn addr(value: u8) -> BdAddr {
        BdAddr::new([value, 0, 0, 0, 0, 0])
    }

    #[test]
    fn device_cache_deduplicates_and_updates_last_seen() {
        let mut state = state();
        let first = state.find_or_insert_device(addr(1), Instant::from_micros(10), 0);
        let second = state.find_or_insert_device(addr(1), Instant::from_micros(20), 0);
        assert_eq!(first, second);
        assert_eq!(state.device_infos().count(), 1);
        assert_eq!(
            state.device_info(first.unwrap()).unwrap().last_seen,
            Instant::from_micros(10)
        );
    }

    #[test]
    fn device_cache_evicts_oldest_unpinned_entry() {
        let mut state = state();
        for index in 0..DEFAULT_MAX_DEVICES as u8 {
            state
                .find_or_insert_device(addr(index), Instant::from_micros(u64::from(index)), 0)
                .unwrap();
        }

        let replacement = state
            .find_or_insert_device(addr(99), Instant::from_micros(100), 0)
            .unwrap();
        assert_eq!(state.find_device(addr(0)), None);
        assert_eq!(state.find_device(addr(99)), Some(replacement));
    }

    #[test]
    fn pinned_device_is_not_evicted() {
        let mut state = state();
        for index in 0..DEFAULT_MAX_DEVICES as u8 {
            state
                .find_or_insert_device(addr(index), Instant::from_micros(u64::from(index)), 0)
                .unwrap();
        }

        // Pin the oldest entry; the next-oldest must be evicted instead.
        let slot = state
            .find_or_insert_device(addr(99), Instant::from_micros(100), 0b1)
            .unwrap();
        assert_eq!(slot, 1);
        assert!(state.find_device(addr(0)).is_some());
        assert_eq!(state.find_device(addr(1)), None);
    }

    #[test]
    fn names_are_truncated_on_utf8_boundaries() {
        let mut entry = DeviceEntry::new(addr(1), Instant::ZERO);
        let mut name = [b'a'; DEVICE_NAME_MAX + 1];
        name[DEVICE_NAME_MAX - 1] = 0xc3;
        name[DEVICE_NAME_MAX] = 0xa9; // Two-octet 'é' straddling the limit.

        entry.set_name(&name, NameOrigin::RemoteNameRequest);
        assert!(entry.name_truncated);
        assert!(!entry.name_is_shortened);
        assert_eq!(
            entry.info().name,
            Some(core::str::from_utf8(&name[..DEVICE_NAME_MAX - 1]).unwrap())
        );
    }

    #[test]
    fn shortened_eir_name_marks_the_name_as_shortened() {
        let mut entry = DeviceEntry::new(addr(1), Instant::ZERO);
        entry.set_name(b"Pee", NameOrigin::ShortenedEir);

        let info = entry.info();
        assert_eq!(info.name, Some("Pee"));
        assert!(info.name_is_shortened);
        assert!(!info.name_truncated);
    }

    #[test]
    fn remote_name_request_outranks_eir_names() {
        let mut entry = DeviceEntry::new(addr(1), Instant::ZERO);
        entry.set_name(b"Short", NameOrigin::ShortenedEir);
        entry.set_name(b"Complete", NameOrigin::CompleteEir);
        entry.set_name(b"Full Device Name", NameOrigin::RemoteNameRequest);

        let info = entry.info();
        assert_eq!(info.name, Some("Full Device Name"));
        assert!(!info.name_is_shortened);
    }

    #[test]
    fn shortened_eir_does_not_overwrite_a_full_name() {
        let mut entry = DeviceEntry::new(addr(1), Instant::ZERO);
        entry.set_name(b"Full Device Name", NameOrigin::RemoteNameRequest);

        // A later inquiry result advertises a shortened name; it must not
        // regress the authoritative Remote Name Request result.
        entry.set_name(b"Full", NameOrigin::ShortenedEir);
        assert_eq!(entry.info().name, Some("Full Device Name"));
        assert!(!entry.info().name_is_shortened);

        // A complete EIR name is likewise lower precedence.
        entry.set_name(b"Other Name", NameOrigin::CompleteEir);
        assert_eq!(entry.info().name, Some("Full Device Name"));
    }

    #[test]
    fn empty_eir_name_does_not_clear_a_name() {
        let mut entry = DeviceEntry::new(addr(1), Instant::ZERO);
        entry.set_name(b"Full Device Name", NameOrigin::RemoteNameRequest);

        // A zero-length complete-name tag is ignored rather than clearing the
        // cached name.
        entry.set_name(b"", NameOrigin::CompleteEir);
        assert_eq!(entry.info().name, Some("Full Device Name"));
        assert!(!entry.info().name_is_shortened);
    }

    #[test]
    fn shortened_eir_does_not_overwrite_a_complete_eir_name() {
        let mut entry = DeviceEntry::new(addr(1), Instant::ZERO);
        entry.set_name(b"Complete", NameOrigin::CompleteEir);
        entry.set_name(b"Short", NameOrigin::ShortenedEir);

        let info = entry.info();
        assert_eq!(info.name, Some("Complete"));
        assert!(!info.name_is_shortened);
    }

    #[test]
    fn remote_name_result_reports_valid_utf8() {
        let mut result = RemoteNameResult::new();
        result.set(b"Peer");
        assert_eq!(result.view(), (Some("Peer"), &b"Peer"[..]));

        result.set(&[0xff, 0xfe]);
        assert_eq!(result.view(), (None, &[0xff, 0xfe][..]));

        result.clear();
        assert_eq!(result.view(), (None, &[][..]));
    }

    #[test]
    fn connection_table_allocates_and_releases() {
        let mut state = state();
        let handle = ConnHandle::new(1).unwrap();
        let connection = Connection {
            handle,
            addr: addr(1),
            role: Role::Central,
            encryption_enabled: false,
            security: SecurityState::NONE,
            security_procedure: None,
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
            link_info: Some(LinkInfoStage::Features),
            disconnecting: false,
            disconnect_deadline: None,
            outstanding_acl: 0,
            host_completions: 0,
            link_supervision_timeout: None,
        };

        assert!(state.insert_connection(connection).is_some());
        assert_eq!(state.connection_count(), 1);
        assert_eq!(state.connection_info(handle).unwrap().addr, addr(1));
        assert_eq!(state.remove_connection(handle).unwrap().handle, handle);
        assert_eq!(state.connection_count(), 0);
    }
}
