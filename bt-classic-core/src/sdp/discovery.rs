//! A profile-agnostic client-side SDP discovery state machine.
//!
//! Profiles discover a peer's service record with the same sequence: open an
//! SDP channel, search for one service class (or an AND pattern of several),
//! request a fixed attribute set, collect one usable record, continue while
//! the response is partial, and
//! close the channel. [`Discovery`] implements that sequence; a profile
//! supplies the search pattern, the attributes it needs, and the parsed
//! record type.
//!
//! The state-changing methods queue the corresponding [`DiscoveryAction`];
//! call [`Discovery::pop_action`] to apply them to the core SDP client.

use bt_core::collections::{Deque, Vec};

use crate::sdp::pdu::MAX_SERVICE_UUIDS;
use crate::{AttributeRange, ChannelDirection, ChannelId, sdp::SDP_PSM, sdp::SdpError};
use bt_core::{ConnHandle, Uuid};

/// Maximum number of actions the discovery can have queued at once.
const MAX_DISCOVERY_ACTIONS: usize = 4;

/// An action a profile must apply to the core SDP client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum DiscoveryAction {
    /// Open an SDP channel to the peer.
    Connect(ConnHandle),
    /// Issue a combined service search and attribute request.
    Search(ConnHandle),
    /// Continue an SDP transaction after a partial response.
    Continue(ConnHandle),
    /// Close the SDP channel.
    Disconnect(ConnHandle),
}

/// Why a profile's SDP discovery failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub enum DiscoveryError {
    /// No usable service record was found.
    NotFound,
    /// The service record or the search pattern was structurally malformed.
    Malformed,
    /// The SDP transaction failed.
    Sdp(SdpError),
    /// The discovery is already active.
    UnexpectedState,
    /// The pending-action queue is full.
    NoResources,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Idle,
    Connecting,
    Searching,
}

enum Pattern {
    Static(&'static [Uuid]),
    Single(Uuid),
    Multiple(Vec<Uuid, MAX_SERVICE_UUIDS>),
}

impl Pattern {
    fn as_slice(&self) -> &[Uuid] {
        match self {
            Self::Static(uuids) => uuids,
            Self::Single(uuid) => core::slice::from_ref(uuid),
            Self::Multiple(uuids) => uuids.as_slice(),
        }
    }
}

/// The shared client-side SDP discovery state machine.
///
/// `T` is the profile's parsed record summary.
pub struct Discovery<T: Copy> {
    phase: Phase,
    handle: Option<ConnHandle>,
    cid: Option<ChannelId>,
    info: Option<T>,
    error: Option<DiscoveryError>,
    pending: Deque<DiscoveryAction, MAX_DISCOVERY_ACTIONS>,
    pattern: Pattern,
    attributes: &'static [AttributeRange],
}

impl<T: Copy> Discovery<T> {
    /// Creates an idle discovery for `pattern` and `attributes`.
    #[must_use]
    pub const fn new(pattern: Uuid, attributes: &'static [AttributeRange]) -> Self {
        Self {
            phase: Phase::Idle,
            handle: None,
            cid: None,
            info: None,
            error: None,
            pending: Deque::new(),
            pattern: Pattern::Single(pattern),
            attributes,
        }
    }

    /// Creates an idle discovery for a static search `pattern` and
    /// `attributes`.
    ///
    /// This is the constructor the declarative [`SdpProbeDescriptor`](super::SdpProbeDescriptor)
    /// uses so a descriptor's pattern slice is borrowed rather than copied into
    /// the discovery state.
    #[must_use]
    pub const fn new_with_pattern(
        pattern: &'static [Uuid],
        attributes: &'static [AttributeRange],
    ) -> Self {
        Self {
            phase: Phase::Idle,
            handle: None,
            cid: None,
            info: None,
            error: None,
            pending: Deque::new(),
            pattern: Pattern::Static(pattern),
            attributes,
        }
    }

    /// Starts discovery on `handle` using the configured pattern.
    pub fn start(&mut self, handle: ConnHandle) -> Result<(), DiscoveryError> {
        self.begin(handle)
    }

    /// Starts discovery on `handle` with a different single-UUID pattern.
    pub fn start_with(&mut self, handle: ConnHandle, uuid: Uuid) -> Result<(), DiscoveryError> {
        self.start_with_pattern(handle, core::slice::from_ref(&uuid))
    }

    /// Starts discovery on `handle` with a custom search pattern.
    ///
    /// The pattern must contain between one and [`MAX_SERVICE_UUIDS`] UUIDs;
    /// every UUID must appear in a matching record (an AND search).
    pub fn start_with_pattern(
        &mut self,
        handle: ConnHandle,
        pattern: &[Uuid],
    ) -> Result<(), DiscoveryError> {
        if self.phase != Phase::Idle {
            return Err(DiscoveryError::UnexpectedState);
        }
        if pattern.is_empty() || pattern.len() > MAX_SERVICE_UUIDS {
            return Err(DiscoveryError::Malformed);
        }
        self.pattern = if let [uuid] = pattern {
            Pattern::Single(*uuid)
        } else {
            let mut uuids = Vec::new();
            uuids
                .extend_from_slice(pattern)
                .map_err(|_| DiscoveryError::NoResources)?;
            Pattern::Multiple(uuids)
        };
        self.begin(handle)
    }

    fn begin(&mut self, handle: ConnHandle) -> Result<(), DiscoveryError> {
        if self.phase != Phase::Idle {
            return Err(DiscoveryError::UnexpectedState);
        }
        let pattern = self.pattern.as_slice();
        if pattern.is_empty() || pattern.len() > MAX_SERVICE_UUIDS {
            return Err(DiscoveryError::Malformed);
        }
        self.phase = Phase::Connecting;
        self.handle = Some(handle);
        self.cid = None;
        self.info = None;
        self.error = None;
        self.pending.clear();
        self.pending
            .push_back(DiscoveryAction::Connect(handle))
            .map_err(|_| DiscoveryError::NoResources)
    }

    /// Returns whether discovery is in progress.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        !matches!(self.phase, Phase::Idle)
    }

    /// Returns the SDP channel, once open.
    pub const fn cid(&self) -> Option<ChannelId> {
        self.cid
    }

    /// Returns whether this discovery owns the active SDP transaction on
    /// `handle`.
    ///
    /// Discovery owns the core SDP client only once its outbound channel is
    /// open. A discovery still connecting, or following another link, must
    /// ignore SDP client events that belong to another profile's transaction.
    #[must_use]
    pub fn owns_transaction(&self, handle: ConnHandle) -> bool {
        self.phase == Phase::Searching && self.handle == Some(handle)
    }

    /// Abandons an active discovery and queues a channel close.
    pub fn abort(&mut self, handle: ConnHandle) {
        if self.is_active() {
            self.phase = Phase::Idle;
            self.handle = None;
            self.cid = None;
            let _ = self.pending.push_back(DiscoveryAction::Disconnect(handle));
        }
    }

    /// Resets discovery without queueing an action.
    pub fn reset(&mut self) {
        self.phase = Phase::Idle;
        self.handle = None;
        self.cid = None;
        self.info = None;
        self.error = None;
        self.pending.clear();
    }

    /// Adopts a locally initiated SDP channel and queues the search.
    ///
    /// An inbound channel belongs to the core SDP server and is ignored; it can
    /// complete concurrently with discovery on the same link. Channels on a
    /// different connection are ignored as well.
    pub fn on_channel_opened(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        direction: ChannelDirection,
    ) {
        if !self.is_active()
            || psm != SDP_PSM
            || direction != ChannelDirection::Outbound
            || self.handle != Some(handle)
        {
            return;
        }
        self.cid = Some(cid);
        if self.phase == Phase::Connecting {
            self.phase = Phase::Searching;
            let _ = self.pending.push_back(DiscoveryAction::Search(handle));
        }
    }

    /// Handles the close of the channel discovery owns.
    ///
    /// An outbound SDP connection can fail before a channel is opened (for
    /// example when the peer refuses the L2CAP connection request). The
    /// channel id is only learned from [`Self::on_channel_opened`], so nothing
    /// can be matched by cid while `Connecting`; a close of an outbound SDP
    /// channel on the target connection in that phase fails the active
    /// discovery instead of leaving it stuck. Closes of other PSMs, inbound
    /// channels, or channels on another connection are ignored.
    pub fn on_channel_closed(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        direction: ChannelDirection,
    ) -> Result<(), DiscoveryError> {
        if psm != SDP_PSM || direction != ChannelDirection::Outbound {
            return Ok(());
        }
        if self.phase == Phase::Connecting {
            if self.handle != Some(handle) {
                return Ok(());
            }
            self.phase = Phase::Idle;
            self.handle = None;
            self.cid = None;
            self.clear_pending_work();
            return Err(DiscoveryError::NotFound);
        }
        if self.cid != Some(cid) || self.handle != Some(handle) {
            return Ok(());
        }
        self.cid = None;
        self.handle = None;
        if self.is_active() {
            self.phase = Phase::Idle;
            self.clear_pending_work();
            return Err(DiscoveryError::NotFound);
        }
        Ok(())
    }

    fn clear_pending_work(&mut self) {
        self.pending.clear();
        self.info = None;
        self.error = None;
    }

    /// Records a parsed service record for the transaction on `handle`.
    ///
    /// Returns whether the record belonged to this discovery's transaction;
    /// events outside it are ignored. `Ok(None)` means the record parsed but
    /// is not usable for this profile. A [`DiscoveryError::NotFound`] is
    /// treated the same way; other errors are remembered and reported when
    /// the transaction completes.
    pub fn on_record(
        &mut self,
        handle: ConnHandle,
        result: Result<Option<T>, DiscoveryError>,
    ) -> bool {
        if !self.owns_transaction(handle) {
            return false;
        }
        match result {
            Ok(Some(info)) => self.info = Some(info),
            Ok(None) | Err(DiscoveryError::NotFound) => {}
            Err(error) => self.error = Some(error),
        }
        true
    }

    /// Completes discovery, queues the channel close, and returns the record.
    ///
    /// Returns `Ok(None)` when this discovery does not own the active
    /// transaction on `handle`, so a profile that receives a broadcast SDP
    /// event ignores another transaction without treating it as an error.
    pub fn on_complete(&mut self, handle: ConnHandle) -> Result<Option<T>, DiscoveryError> {
        if !self.owns_transaction(handle) {
            return Ok(None);
        }
        self.phase = Phase::Idle;
        self.handle = None;
        self.cid = None;
        let _ = self.pending.push_back(DiscoveryAction::Disconnect(handle));
        match self.info.take() {
            Some(info) => Ok(Some(info)),
            None => Err(self.error.take().unwrap_or(DiscoveryError::NotFound)),
        }
    }

    /// Queues a continuation after a partial response.
    pub fn on_more(&mut self, handle: ConnHandle) {
        if self.owns_transaction(handle) {
            let _ = self.pending.push_back(DiscoveryAction::Continue(handle));
        }
    }

    /// Abandons discovery after an SDP transaction error.
    ///
    /// Returns `None` when the error belongs to another transaction, so a
    /// broadcast SDP event cannot fail an idle profile.
    #[must_use]
    pub fn on_error(&mut self, handle: ConnHandle, error: SdpError) -> Option<DiscoveryError> {
        if !self.owns_transaction(handle) {
            return None;
        }
        self.abort(handle);
        Some(DiscoveryError::Sdp(error))
    }

    /// Returns the next queued action.
    pub fn pop_action(&mut self) -> Option<DiscoveryAction> {
        self.pending.pop_front()
    }

    /// Returns whether an action is queued.
    #[must_use]
    pub fn has_action(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Returns the current service search pattern.
    #[must_use]
    pub fn pattern(&self) -> &[Uuid] {
        self.pattern.as_slice()
    }

    /// Returns the attribute ranges to request.
    #[must_use]
    pub const fn attributes(&self) -> &'static [AttributeRange] {
        self.attributes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MIN_DYNAMIC_CID;

    static ATTRIBUTES: [AttributeRange; 1] = [AttributeRange::single(0x0001)];

    fn handle() -> ConnHandle {
        ConnHandle::new(0x0001).unwrap()
    }

    fn cid() -> ChannelId {
        ChannelId::new(MIN_DYNAMIC_CID).unwrap()
    }

    #[test]
    fn successful_discovery_walks_connect_search_continue_and_disconnect() {
        let handle = handle();
        let mut discovery = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);

        discovery.start(handle).unwrap();
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Connect(handle))
        );

        discovery.on_channel_opened(handle, cid(), SDP_PSM, ChannelDirection::Outbound);
        assert_eq!(discovery.cid(), Some(cid()));
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Search(handle))
        );

        discovery.on_record(handle, Ok(Some(7)));
        discovery.on_more(handle);
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Continue(handle))
        );

        assert_eq!(discovery.on_complete(handle), Ok(Some(7)));
        assert!(!discovery.is_active());
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Disconnect(handle))
        );
    }

    #[test]
    fn inbound_channels_are_ignored() {
        let handle = handle();
        let mut discovery = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        discovery.start(handle).unwrap();
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Connect(handle))
        );

        discovery.on_channel_opened(handle, cid(), SDP_PSM, ChannelDirection::Inbound);
        assert_eq!(discovery.cid(), None);
        assert_eq!(discovery.pop_action(), None);
    }

    #[test]
    fn unusable_records_are_not_returned() {
        let handle = handle();
        let mut discovery = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        discovery.start(handle).unwrap();
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Connect(handle))
        );

        discovery.on_channel_opened(handle, cid(), SDP_PSM, ChannelDirection::Outbound);
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Search(handle))
        );
        discovery.on_record(handle, Ok(None));
        assert_eq!(discovery.on_complete(handle), Err(DiscoveryError::NotFound));
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Disconnect(handle))
        );
    }

    #[test]
    fn start_with_pattern_retains_every_uuid() {
        let handle = handle();
        let mut discovery = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        let pattern = [Uuid::Uuid16(0x1101), Uuid::Uuid16(0x0008)];

        discovery.start_with_pattern(handle, &pattern).unwrap();
        assert_eq!(discovery.pattern(), &pattern);
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Connect(handle))
        );

        discovery.on_channel_opened(handle, cid(), SDP_PSM, ChannelDirection::Outbound);
        let _ = discovery.pop_action();
        assert_eq!(discovery.pattern(), &pattern);
    }

    #[test]
    fn start_with_pattern_rejects_empty_and_oversized_patterns() {
        let handle = handle();
        let mut discovery = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        assert_eq!(
            discovery.start_with_pattern(handle, &[]),
            Err(DiscoveryError::Malformed)
        );
        let too_many = [Uuid::Uuid16(0x1101); MAX_SERVICE_UUIDS + 1];
        assert_eq!(
            discovery.start_with_pattern(handle, &too_many),
            Err(DiscoveryError::Malformed)
        );
        assert!(!discovery.is_active());
        assert_eq!(discovery.pattern(), &[Uuid::Uuid16(0x1101)]);
    }

    #[test]
    fn channel_close_while_connecting_fails_the_discovery() {
        let handle = handle();
        let mut discovery = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        discovery.start(handle).unwrap();
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Connect(handle))
        );

        // The peer refuses the connection before any channel is opened.
        assert_eq!(
            discovery.on_channel_closed(handle, cid(), SDP_PSM, ChannelDirection::Outbound),
            Err(DiscoveryError::NotFound)
        );
        assert!(!discovery.is_active());
        assert!(!discovery.has_action());
        // The link can be retried once the failure has been reported.
        discovery.start(handle).unwrap();
        assert_eq!(
            discovery.pop_action(),
            Some(DiscoveryAction::Connect(handle))
        );
    }

    #[test]
    fn unrelated_channel_closes_do_not_fail_connecting_discovery() {
        let handle = handle();
        let other_handle = ConnHandle::new(2).unwrap();
        let mut discovery = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        discovery.start(handle).unwrap();
        let _ = discovery.pop_action();

        // Another PSM, an inbound SDP channel, and a channel on another
        // connection are all ignored while the SDP channel is connecting.
        assert_eq!(
            discovery.on_channel_closed(handle, cid(), 0x0019, ChannelDirection::Outbound,),
            Ok(())
        );
        assert_eq!(
            discovery.on_channel_closed(handle, cid(), SDP_PSM, ChannelDirection::Inbound,),
            Ok(())
        );
        assert_eq!(
            discovery.on_channel_closed(other_handle, cid(), SDP_PSM, ChannelDirection::Outbound,),
            Ok(())
        );
        assert!(discovery.is_active());

        // Only an outbound SDP channel close on the target connection fails it.
        assert_eq!(
            discovery.on_channel_closed(handle, cid(), SDP_PSM, ChannelDirection::Outbound),
            Err(DiscoveryError::NotFound)
        );
        assert!(!discovery.is_active());
    }

    #[test]
    fn other_connections_are_not_adopted() {
        let handle = handle();
        let other_handle = ConnHandle::new(2).unwrap();
        let mut discovery = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        discovery.start(handle).unwrap();
        let _ = discovery.pop_action();

        discovery.on_channel_opened(other_handle, cid(), SDP_PSM, ChannelDirection::Outbound);
        assert_eq!(discovery.cid(), None);
        assert!(!discovery.has_action());
    }

    #[test]
    fn channel_loss_and_sdp_errors_release_the_channel() {
        let handle = handle();

        let mut closed = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        closed.start(handle).unwrap();
        let _ = closed.pop_action();
        closed.on_channel_opened(handle, cid(), SDP_PSM, ChannelDirection::Outbound);
        let _ = closed.pop_action();
        assert_eq!(
            closed.on_channel_closed(handle, cid(), SDP_PSM, ChannelDirection::Outbound),
            Err(DiscoveryError::NotFound)
        );
        assert!(!closed.is_active());

        let mut failed = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        failed.start(handle).unwrap();
        let _ = failed.pop_action();
        failed.on_channel_opened(handle, cid(), SDP_PSM, ChannelDirection::Outbound);
        let _ = failed.pop_action();
        assert_eq!(
            failed.on_error(handle, SdpError::Malformed),
            Some(DiscoveryError::Sdp(SdpError::Malformed))
        );
        assert!(!failed.is_active());
        assert_eq!(
            failed.pop_action(),
            Some(DiscoveryAction::Disconnect(handle))
        );
    }

    #[test]
    fn events_outside_an_owned_transaction_are_ignored() {
        let handle = handle();
        let other_handle = ConnHandle::new(2).unwrap();
        let mut discovery = Discovery::<u16>::new(Uuid::Uuid16(0x1101), &ATTRIBUTES);
        discovery.start(handle).unwrap();
        let _ = discovery.pop_action();
        assert!(!discovery.owns_transaction(handle));

        // A profile that is still connecting must not consume another
        // profile's SDP transaction on the same link.
        discovery.on_record(handle, Ok(Some(7)));
        discovery.on_more(handle);
        assert_eq!(discovery.pop_action(), None);
        assert_eq!(discovery.on_complete(handle), Ok(None));
        assert!(discovery.is_active());

        discovery.on_channel_opened(handle, cid(), SDP_PSM, ChannelDirection::Outbound);
        let _ = discovery.pop_action();
        assert!(discovery.owns_transaction(handle));
        assert!(!discovery.owns_transaction(other_handle));

        // Once it owns the transaction, another link's completion is ignored.
        assert_eq!(discovery.on_complete(other_handle), Ok(None));
        assert_eq!(discovery.on_error(other_handle, SdpError::Malformed), None);
        assert!(discovery.is_active());
        discovery.on_record(handle, Ok(Some(7)));
        assert_eq!(discovery.on_complete(handle), Ok(Some(7)));
    }
}
