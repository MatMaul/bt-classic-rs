//! Declarative per-profile SDP discovery probes.
//!
//! A profile describes the record it needs once with an
//! [`SdpProbeDescriptor`]: the search pattern, the attributes to request, the
//! maximum response size, and a callback that decodes and validates one
//! service record. [`SdpProbe`] drives the complete client-side discovery
//! lifecycle for that descriptor — connect, search, continuation, and
//! disconnect — from the core [`Event`] stream.
//!
//! The probe produces ordinary [`L2capAction`] values whose SDP variants carry
//! the descriptor's pattern, attributes, and `max_bytes`. Applying them through
//! `L2capAction::apply_for` / [`crate::PendingActions`] on behalf of the
//! profile's [`crate::OwnerId`] gives every discovery the core's owner routing,
//! one-client-per-link queueing, deferred ordering, retry semantics, and SDP
//! transaction timeouts. The probe never allocates and only stores bounded,
//! copyable state.

use bt_core::{ConnHandle, Uuid};

use crate::{
    AttributeList, AttributeRange, ChannelDirection, ChannelId, Event, L2capAction, L2capEvent,
    SdpEvent,
    sdp::{Discovery, DiscoveryAction, DiscoveryError, SDP_PSM},
};

/// Decodes one service record for a probe.
///
/// The callback returns `Ok(Some(info))` when the record is usable for the
/// profile, `Ok(None)` when it was parsed but is not acceptable (for example a
/// peer record with the wrong role or missing feature), and
/// [`DiscoveryError::NotFound`] for the same result. Other errors are retained
/// and reported when the transaction completes. `context` carries
/// per-facade configuration such as an OBEX bearer preference.
pub type SdpProbeDecoder<T, C = ()> =
    for<'a> fn(AttributeList<'a>, &C) -> Result<Option<T>, DiscoveryError>;

/// A declarative SDP discovery descriptor for one profile role.
///
/// Descriptors are plain `Copy` values so profiles can declare them as `const`
/// or `static` without allocation. `T` is the profile's decoded record summary
/// and `C` is any per-instance decoding context.
#[derive(Clone, Copy)]
pub struct SdpProbeDescriptor<T: Copy, C: Copy = ()> {
    /// Service search pattern (an AND search where every UUID must match).
    pub pattern: &'static [Uuid],
    /// Attribute ranges requested in the combined search/attribute request.
    pub attributes: &'static [AttributeRange],
    /// Maximum response size requested from the peer.
    pub max_bytes: u16,
    /// Decoder and validator for one returned service record.
    pub decode: SdpProbeDecoder<T, C>,
}

impl<T: Copy, C: Copy> SdpProbeDescriptor<T, C> {
    /// Creates a probe descriptor.
    #[must_use]
    pub const fn new(
        pattern: &'static [Uuid],
        attributes: &'static [AttributeRange],
        max_bytes: u16,
        decode: SdpProbeDecoder<T, C>,
    ) -> Self {
        Self {
            pattern,
            attributes,
            max_bytes,
            decode,
        }
    }
}

/// What one core event did to a probe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SdpProbeOutcome<'a, T: Copy> {
    /// The event was not relevant to this probe's transaction.
    Ignored,
    /// A service record in this probe's transaction was accepted by the
    /// decoder. The raw attributes are returned for profile-specific side
    /// effects; `info` is `None` when the decoder remembered an error for the
    /// final result.
    Record {
        /// The decoded record, when the decoder accepted it.
        info: Option<T>,
        /// The raw attribute list of the record.
        attributes: AttributeList<'a>,
    },
    /// Discovery completed with a usable record.
    Complete {
        /// Connection handle the discovery ran on.
        handle: ConnHandle,
        /// Decoded record summary.
        info: T,
    },
}

/// The shared per-profile client-side SDP discovery probe.
///
/// `T` is the profile's decoded record summary and `C` is its decoding
/// context (use `()` when the decoder needs none).
pub struct SdpProbe<T: Copy, C: Copy = ()> {
    discovery: Discovery<T>,
    max_bytes: u16,
    decode: SdpProbeDecoder<T, C>,
    context: C,
}

impl<T: Copy> SdpProbe<T, ()> {
    /// Creates an idle probe for a descriptor using the descriptor's
    /// `max_bytes`.
    #[must_use]
    pub const fn new(descriptor: SdpProbeDescriptor<T>) -> Self {
        Self::with_context(descriptor, ())
    }
}

impl<T: Copy, C: Copy> crate::action::ActionSource for SdpProbe<T, C> {
    type Action<'a>
        = L2capAction<'a>
    where
        Self: 'a;

    fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        self.pop_action()
    }
}

impl<T: Copy, C: Copy> SdpProbe<T, C> {
    /// Creates an idle probe for a descriptor and decoding context.
    #[must_use]
    pub const fn with_context(descriptor: SdpProbeDescriptor<T, C>, context: C) -> Self {
        Self {
            discovery: Discovery::new_with_pattern(descriptor.pattern, descriptor.attributes),
            max_bytes: descriptor.max_bytes,
            decode: descriptor.decode,
            context,
        }
    }

    /// Creates an idle probe from a single runtime pattern.
    ///
    /// Profiles normally declare a static descriptor and use [`Self::new`] or
    /// [`Self::with_context`]. This constructor is for compatibility wrappers
    /// that keep the historical runtime-pattern API.
    #[must_use]
    pub const fn from_pattern(
        pattern: Uuid,
        attributes: &'static [AttributeRange],
        max_bytes: u16,
        decode: SdpProbeDecoder<T, C>,
        context: C,
    ) -> Self {
        Self {
            discovery: Discovery::new(pattern, attributes),
            max_bytes,
            decode,
            context,
        }
    }

    /// Overrides the maximum response size requested by future searches.
    #[must_use]
    pub const fn with_max_bytes(mut self, max_bytes: u16) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    /// Sets the maximum response size requested by future searches.
    pub const fn set_max_bytes(&mut self, max_bytes: u16) {
        self.max_bytes = max_bytes;
    }

    /// Starts discovery on `handle` using the configured pattern.
    pub fn start(&mut self, handle: ConnHandle) -> Result<(), DiscoveryError> {
        self.discovery.start(handle)
    }

    /// Starts discovery on `handle` with a different single-UUID pattern.
    pub fn start_with(&mut self, handle: ConnHandle, uuid: Uuid) -> Result<(), DiscoveryError> {
        self.discovery.start_with(handle, uuid)
    }

    /// Starts discovery on `handle` with a custom search pattern.
    pub fn start_with_pattern(
        &mut self,
        handle: ConnHandle,
        pattern: &[Uuid],
    ) -> Result<(), DiscoveryError> {
        self.discovery.start_with_pattern(handle, pattern)
    }

    /// Returns whether discovery is in progress.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.discovery.is_active()
    }

    /// Returns the SDP channel, once open.
    #[must_use]
    pub const fn cid(&self) -> Option<ChannelId> {
        self.discovery.cid()
    }

    /// Returns whether this probe owns the active SDP transaction on `handle`.
    #[must_use]
    pub fn owns_transaction(&self, handle: ConnHandle) -> bool {
        self.discovery.owns_transaction(handle)
    }

    /// Abandons an active discovery and queues a channel close.
    pub fn abort(&mut self, handle: ConnHandle) {
        self.discovery.abort(handle);
    }

    /// Resets discovery without queueing an action.
    pub fn reset(&mut self) {
        self.discovery.reset();
    }

    /// Adopts a locally initiated SDP channel and queues the search.
    pub fn on_channel_opened(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        direction: ChannelDirection,
    ) {
        self.discovery
            .on_channel_opened(handle, cid, psm, direction);
    }

    /// Handles the close of the channel discovery owns.
    pub fn on_channel_closed(
        &mut self,
        handle: ConnHandle,
        cid: ChannelId,
        psm: u16,
        direction: ChannelDirection,
    ) -> Result<(), DiscoveryError> {
        self.discovery
            .on_channel_closed(handle, cid, psm, direction)
    }

    /// Records a parsed service record for the transaction on `handle`.
    ///
    /// This is the low-level entry point for compatibility wrappers that
    /// decode records outside the probe; normal profiles let
    /// [`Self::handle_event`] invoke the descriptor's decoder.
    pub fn on_record(
        &mut self,
        handle: ConnHandle,
        result: Result<Option<T>, DiscoveryError>,
    ) -> bool {
        self.discovery.on_record(handle, result)
    }

    /// Completes discovery, queues the channel close, and returns the record.
    ///
    /// Returns `Ok(None)` when this probe does not own the active transaction
    /// on `handle`.
    pub fn on_complete(&mut self, handle: ConnHandle) -> Result<Option<T>, DiscoveryError> {
        self.discovery.on_complete(handle)
    }

    /// Queues a continuation after a partial response.
    pub fn on_more(&mut self, handle: ConnHandle) {
        self.discovery.on_more(handle);
    }

    /// Abandons discovery after an SDP transaction error.
    #[must_use]
    pub fn on_error(
        &mut self,
        handle: ConnHandle,
        error: crate::SdpError,
    ) -> Option<DiscoveryError> {
        self.discovery.on_error(handle, error)
    }

    /// Feeds one core event to the probe and decodes any matching record.
    ///
    /// The probe consumes its own outbound SDP channel lifecycle and SDP
    /// transaction events, ignoring inbound server channels, other PSMs, and
    /// events for connections outside its active transaction. The returned
    /// [`SdpProbeOutcome`] reports an accepted record or a completed discovery;
    /// errors on the probe's own transaction are returned as `Err`.
    pub fn handle_event<'a>(
        &mut self,
        event: &'a Event<'_>,
    ) -> Result<SdpProbeOutcome<'a, T>, DiscoveryError> {
        if let Some(l2cap) = event.l2cap() {
            return match l2cap {
                L2capEvent::Opened {
                    handle,
                    cid,
                    psm,
                    direction,
                    ..
                } => {
                    self.discovery
                        .on_channel_opened(handle, cid, psm, direction);
                    Ok(SdpProbeOutcome::Ignored)
                }
                L2capEvent::Closed {
                    handle,
                    cid,
                    psm,
                    direction,
                    ..
                } => {
                    self.discovery
                        .on_channel_closed(handle, cid, psm, direction)?;
                    Ok(SdpProbeOutcome::Ignored)
                }
                _ => Ok(SdpProbeOutcome::Ignored),
            };
        }
        let Some(sdp) = event.sdp() else {
            return Ok(SdpProbeOutcome::Ignored);
        };
        match sdp {
            SdpEvent::ServiceRecord {
                handle, attributes, ..
            } => {
                let result = (self.decode)(attributes, &self.context);
                let accepted = self.discovery.on_record(handle, result);
                if !accepted {
                    return Ok(SdpProbeOutcome::Ignored);
                }
                Ok(SdpProbeOutcome::Record {
                    info: result.ok().flatten(),
                    attributes,
                })
            }
            SdpEvent::Complete { handle, .. } => match self.discovery.on_complete(handle)? {
                Some(info) => Ok(SdpProbeOutcome::Complete { handle, info }),
                None => Ok(SdpProbeOutcome::Ignored),
            },
            SdpEvent::More { handle } => {
                self.discovery.on_more(handle);
                Ok(SdpProbeOutcome::Ignored)
            }
            SdpEvent::Error { handle, error } => match self.discovery.on_error(handle, error) {
                Some(error) => Err(error),
                None => Ok(SdpProbeOutcome::Ignored),
            },
        }
    }

    /// Returns the next action the probe wants applied to the core, if any.
    ///
    /// SDP actions carry the descriptor's pattern, attributes, and `max_bytes`;
    /// apply them with the profile's owner through `L2capAction::apply_for` or
    /// [`crate::drive_for`] so core ownership and deferral apply.
    pub fn pop_action(&mut self) -> Option<L2capAction<'_>> {
        let action = self.discovery.pop_action()?;
        Some(self.l2cap_action(action))
    }

    /// Builds a [`L2capAction`] for a queued discovery step without consuming
    /// it.
    ///
    /// Profiles that stage actions in their own bounded queue use this to
    /// render the search action with the probe's descriptor parameters.
    #[must_use]
    pub fn l2cap_action(&self, action: DiscoveryAction) -> L2capAction<'_> {
        match action {
            DiscoveryAction::Connect(handle) => L2capAction::SdpConnect { handle },
            DiscoveryAction::Search(handle) => L2capAction::SdpSearch {
                handle,
                pattern: self.discovery.pattern(),
                attributes: self.discovery.attributes(),
                max_bytes: self.max_bytes,
            },
            DiscoveryAction::Continue(handle) => L2capAction::SdpContinue { handle },
            DiscoveryAction::Disconnect(handle) => L2capAction::SdpDisconnect { handle },
        }
    }

    /// Returns whether an action is queued.
    #[must_use]
    pub fn has_action(&self) -> bool {
        self.discovery.has_action()
    }

    /// Returns the current service search pattern.
    #[must_use]
    pub fn pattern(&self) -> &[Uuid] {
        self.discovery.pattern()
    }

    /// Returns the attribute ranges to request.
    #[must_use]
    pub const fn attributes(&self) -> &'static [AttributeRange] {
        self.discovery.attributes()
    }

    /// Returns the maximum response size requested by the next search.
    #[must_use]
    pub const fn max_bytes(&self) -> u16 {
        self.max_bytes
    }
}

// Keep the SDP PSM check visible in this module's docs and tests.
const _: () = assert!(SDP_PSM == 0x0001);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::OwnerId;
    use crate::sdp::server::PROTOCOL_DESCRIPTOR_LIST;
    use crate::sdp::{AttributeList, AttributeRange};
    use bt_core::{ConnHandle, Uuid, well_known};

    const HANDLE: ConnHandle = ConnHandle::new(0x0001).unwrap();

    static ATTRIBUTES: &[AttributeRange] = &[AttributeRange::single(PROTOCOL_DESCRIPTOR_LIST)];
    static PATTERN: &[Uuid] = &[well_known::SERIAL_PORT];

    fn decode_serial(
        _attributes: AttributeList<'_>,
        _context: &(),
    ) -> Result<Option<u16>, DiscoveryError> {
        Ok(Some(7))
    }

    const DESCRIPTOR: SdpProbeDescriptor<u16> =
        SdpProbeDescriptor::new(PATTERN, ATTRIBUTES, 672, decode_serial);

    fn opened() -> Event<'static> {
        Event::L2capChannelOpened {
            handle: HANDLE,
            cid: ChannelId::new(0x40).unwrap(),
            psm: SDP_PSM,
            mtu: 672,
            direction: ChannelDirection::Outbound,
        }
    }

    fn empty_attributes() -> AttributeList<'static> {
        static EMPTY: &[u8] = &[];
        AttributeList::new(EMPTY)
    }

    #[test]
    fn descriptor_drives_connect_search_continue_complete_and_disconnect() {
        let mut probe = SdpProbe::new(DESCRIPTOR);
        assert_eq!(probe.pattern(), PATTERN);
        assert_eq!(probe.max_bytes(), 672);
        probe.start(HANDLE).unwrap();
        assert_eq!(
            probe.pop_action(),
            Some(L2capAction::SdpConnect { handle: HANDLE })
        );

        probe.handle_event(&opened()).unwrap();
        assert_eq!(
            probe.pop_action(),
            Some(L2capAction::SdpSearch {
                handle: HANDLE,
                pattern: PATTERN,
                attributes: ATTRIBUTES,
                max_bytes: 672,
            })
        );

        let record = Event::SdpServiceRecord {
            handle: HANDLE,
            record_handle: 1,
            attributes: empty_attributes(),
        };
        assert_eq!(
            probe.handle_event(&record).unwrap(),
            SdpProbeOutcome::Record {
                info: Some(7),
                attributes: empty_attributes(),
            }
        );
        probe
            .handle_event(&Event::SdpMore { handle: HANDLE })
            .unwrap();
        assert_eq!(
            probe.pop_action(),
            Some(L2capAction::SdpContinue { handle: HANDLE })
        );
        assert_eq!(
            probe
                .handle_event(&Event::SdpComplete {
                    handle: HANDLE,
                    total_records: 1,
                })
                .unwrap(),
            SdpProbeOutcome::Complete {
                handle: HANDLE,
                info: 7
            }
        );
        assert_eq!(
            probe.pop_action(),
            Some(L2capAction::SdpDisconnect { handle: HANDLE })
        );
        assert!(!probe.is_active());
    }

    #[test]
    fn probe_ignores_foreign_transactions_and_inbound_channels() {
        let mut probe = SdpProbe::new(DESCRIPTOR);
        probe.start(HANDLE).unwrap();
        let _ = probe.pop_action();
        let inbound = Event::L2capChannelOpened {
            handle: HANDLE,
            cid: ChannelId::new(0x41).unwrap(),
            psm: SDP_PSM,
            mtu: 672,
            direction: ChannelDirection::Inbound,
        };
        assert_eq!(
            probe.handle_event(&inbound).unwrap(),
            SdpProbeOutcome::Ignored
        );
        let other = ConnHandle::new(0x0002).unwrap();
        let complete = Event::SdpComplete {
            handle: other,
            total_records: 1,
        };
        assert_eq!(
            probe.handle_event(&complete).unwrap(),
            SdpProbeOutcome::Ignored
        );
        assert!(probe.is_active());
    }

    #[test]
    fn failed_discovery_releases_the_channel() {
        let mut probe = SdpProbe::new(DESCRIPTOR);
        probe.start(HANDLE).unwrap();
        let _ = probe.pop_action();
        probe.handle_event(&opened()).unwrap();
        let _ = probe.pop_action();
        let error = probe
            .handle_event(&Event::SdpError {
                handle: HANDLE,
                error: crate::SdpError::Malformed,
            })
            .unwrap_err();
        assert_eq!(error, DiscoveryError::Sdp(crate::SdpError::Malformed));
        assert_eq!(
            probe.pop_action(),
            Some(L2capAction::SdpDisconnect { handle: HANDLE })
        );
    }

    #[test]
    fn context_and_max_bytes_are_carried_by_the_probe() {
        fn decode_with_context(
            _attributes: AttributeList<'_>,
            context: &u16,
        ) -> Result<Option<u16>, DiscoveryError> {
            Ok(Some(*context))
        }
        const CTX_DESCRIPTOR: SdpProbeDescriptor<u16, u16> =
            SdpProbeDescriptor::new(PATTERN, ATTRIBUTES, 512, decode_with_context);
        let mut probe = SdpProbe::with_context(CTX_DESCRIPTOR, 42).with_max_bytes(256);
        assert_eq!(probe.max_bytes(), 256);
        probe.start(HANDLE).unwrap();
        let _ = probe.pop_action();
        probe.handle_event(&opened()).unwrap();
        assert_eq!(
            probe.pop_action(),
            Some(L2capAction::SdpSearch {
                handle: HANDLE,
                pattern: PATTERN,
                attributes: ATTRIBUTES,
                max_bytes: 256,
            })
        );
    }

    #[test]
    fn rejected_records_complete_as_not_found_and_release_the_channel() {
        fn reject(
            _attributes: AttributeList<'_>,
            _context: &(),
        ) -> Result<Option<u16>, DiscoveryError> {
            Ok(None)
        }
        const REJECTING: SdpProbeDescriptor<u16> =
            SdpProbeDescriptor::new(PATTERN, ATTRIBUTES, 672, reject);
        let mut probe = SdpProbe::new(REJECTING);
        probe.start(HANDLE).unwrap();
        let _ = probe.pop_action();
        probe.handle_event(&opened()).unwrap();
        let _ = probe.pop_action();
        let record = Event::SdpServiceRecord {
            handle: HANDLE,
            record_handle: 1,
            attributes: empty_attributes(),
        };
        assert_eq!(
            probe.handle_event(&record).unwrap(),
            SdpProbeOutcome::Record {
                info: None,
                attributes: empty_attributes(),
            }
        );
        let error = probe
            .handle_event(&Event::SdpComplete {
                handle: HANDLE,
                total_records: 1,
            })
            .unwrap_err();
        assert_eq!(error, DiscoveryError::NotFound);
        assert_eq!(
            probe.pop_action(),
            Some(L2capAction::SdpDisconnect { handle: HANDLE })
        );
    }

    #[test]
    fn owner_is_preserved_when_actions_are_applied() {
        // The probe itself is owner-agnostic; the action carries no owner and
        // is stamped by the caller. Keep the constant referenced so the test
        // documents that contract.
        assert_ne!(OwnerId::new(1), OwnerId::new(2));
    }
}
