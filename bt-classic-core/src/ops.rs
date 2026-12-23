//! Host operations and profile lifecycle traits.
//!
//! Profile facades only need a small, well-defined surface of the core stack to
//! apply their actions and register their PSMs. [`HostOps`] exposes exactly
//! that surface, so facades (and the action retry queues in [`crate::pending`])
//! can be generic over any stack that implements it instead of hard-coding
//! [`crate::DefaultHost`].
//!
//! The lifecycle is split into small, orthogonal traits so every facade,
//! regardless of whether it owns an RFCOMM session or emits OBEX actions, can
//! be driven the same way:
//!
//! - [`CoreEventHandler`] consumes routed core events.
//! - [`crate::ActionSource`] yields queued actions.
//! - [`Timeline`] expires timers and reports the next deadline.
//! - [`Registrar`] registers the facade's PSM policies and assigns their owner.
//! - [`Listening`] starts and reports inbound acceptance.
//!
//! [`Profile`] bundles the first three lifecycle pieces; [`ActionProfile`] adds
//! the core action source, and the OBEX crate adds an equivalent bundle around
//! its own action source. A multi-profile driver can rely on [`Profile`] for
//! registration, routing, timers, and deadlines, and on either [`ActionProfile`]
//! or the OBEX bundle for the service pass.

use crate::action::ActionSource;
use crate::{
    AttributeRange, ChannelId, ConnectionResult, Event, Host, L2capChannelParams, OwnerId, Psm,
    PsmPolicy, RoutedEvent, ScoParams,
};
use bt_core::{ConnHandle, Error, HostRejectReason, Instant, Uuid};

/// A profile facade that consumes core events.
///
/// Implementing this trait lets an application hand its facades to [`dispatch`],
/// which delivers channel-scoped L2CAP events and SDP transaction events only
/// to the facade that owns them, and broadcasts link, GAP, SCO, and other
/// unowned events to every facade.
///
/// An implementation usually forwards to the facade's inherent
/// `handle_core_event` method:
///
/// ```ignore
/// impl CoreEventHandler for MyFacade {
///     type Error = MyError;
///
///     fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Self::Error> {
///         MyFacade::handle_core_event(self, now, event)
///     }
/// }
/// ```
pub trait CoreEventHandler {
    /// Error returned when the facade rejects an event.
    type Error: core::fmt::Debug;

    /// Consumes one core event.
    fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Self::Error>;
}

/// Object-safe form of [`CoreEventHandler`] with type-erased errors.
///
/// This trait is implemented for every [`CoreEventHandler`], so applications do
/// not implement it directly.
pub trait DynCoreEventHandler {
    /// Consumes one core event and reports a rejection to `on_error`.
    fn handle_core_event(
        &mut self,
        now: Instant,
        event: &Event<'_>,
        on_error: &mut dyn FnMut(&dyn core::fmt::Debug),
    );
}

impl<T: CoreEventHandler> DynCoreEventHandler for T {
    fn handle_core_event(
        &mut self,
        now: Instant,
        event: &Event<'_>,
        on_error: &mut dyn FnMut(&dyn core::fmt::Debug),
    ) {
        if let Err(error) = CoreEventHandler::handle_core_event(self, now, event) {
            on_error(&error);
        }
    }
}

/// A facade paired with the owner assigned to it.
///
/// Build one for each facade and pass the slice to [`dispatch`]. The owner must
/// be the same value passed to [`Registrar::register`].
pub struct RoutedHandler<'a> {
    owner: OwnerId,
    handler: &'a mut dyn DynCoreEventHandler,
}

impl<'a> RoutedHandler<'a> {
    /// Pairs a facade with its owner.
    pub fn new<H: CoreEventHandler>(owner: OwnerId, handler: &'a mut H) -> Self {
        Self { owner, handler }
    }

    /// Returns the owner assigned to the facade.
    #[must_use]
    pub const fn owner(&self) -> OwnerId {
        self.owner
    }
}

/// Delivers one routed core event to the facades that should see it.
///
/// Channel-scoped L2CAP events and SDP transaction events go only to the
/// facade whose [`OwnerId`] matches [`RoutedEvent::owner`]. Every other event
/// is broadcast to all handlers. A facade rejection is passed to `on_error`;
/// the remaining handlers still see the event.
pub fn dispatch(
    now: Instant,
    routed: RoutedEvent<'_>,
    handlers: &mut [RoutedHandler<'_>],
    on_error: &mut dyn FnMut(&dyn core::fmt::Debug),
) {
    for handler in handlers.iter_mut() {
        if routed.is_for(handler.owner) {
            handler
                .handler
                .handle_core_event(now, &routed.event, on_error);
        }
    }
}

/// Assigns a registered PSM to `owner` if the PSM exists.
///
/// A PSM that the stack never registered is skipped, so a facade can declare an
/// optional service that its configuration disabled.
pub fn assign_owner<S: HostOps + ?Sized>(
    stack: &mut S,
    psm: Psm,
    owner: OwnerId,
) -> Result<(), Error> {
    match stack.set_psm_owner(psm, owner) {
        Ok(()) | Err(Error::NotFound) => Ok(()),
        Err(error) => Err(error),
    }
}

/// Checks whether `owner` may operate on `cid`.
///
/// Returns `Ok(true)` when the channel is unowned and the caller may claim it.
/// Returns `Ok(false)` when the channel already belongs to `owner`. A missing
/// channel reports [`Error::NotFound`], which action application treats as a
/// completed teardown.
pub(crate) fn authorize_l2cap<S: HostOps + ?Sized>(
    stack: &S,
    cid: ChannelId,
    owner: OwnerId,
    claim_unowned: bool,
) -> Result<bool, Error> {
    match stack.l2cap_owner(cid) {
        None => Err(Error::NotFound),
        Some(channel_owner) if channel_owner == owner => Ok(false),
        Some(OwnerId::UNOWNED) if claim_unowned && owner != OwnerId::UNOWNED => Ok(true),
        Some(_) => Err(Error::NotOwner),
    }
}

/// The stack operations profile actions require.
///
/// This is implemented for every [`Host`] instantiation. A test double or a
/// custom harness can implement it to apply facade actions without owning the
/// full stack.
pub trait HostOps {
    /// Registers or updates an unowned PSM policy.
    fn register_psm(&mut self, psm: Psm, policy: PsmPolicy) -> Result<(), Error>;

    /// Registers or updates a PSM policy on behalf of `owner`.
    fn register_psm_for(
        &mut self,
        psm: Psm,
        owner: OwnerId,
        policy: PsmPolicy,
    ) -> Result<(), Error>;

    /// Returns the facade that owns `psm`, or `None` when it is not
    /// registered.
    fn psm_owner(&self, psm: Psm) -> Option<OwnerId>;

    /// Assigns a registered PSM to a profile facade.
    fn set_psm_owner(&mut self, psm: Psm, owner: OwnerId) -> Result<(), Error>;

    /// Opens the SDP channel to `handle`.
    fn sdp_connect(&mut self, now: Instant, handle: ConnHandle) -> Result<(), Error>;

    /// Opens the SDP channel to `handle` on behalf of `owner`.
    fn sdp_connect_for(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        owner: OwnerId,
    ) -> Result<(), Error> {
        let _ = owner;
        self.sdp_connect(now, handle)
    }

    /// Closes the SDP channel to `handle`.
    fn sdp_disconnect(&mut self, handle: ConnHandle) -> Result<(), Error>;

    /// Closes the SDP channel to `handle` on behalf of `owner`.
    fn sdp_disconnect_for(&mut self, handle: ConnHandle, owner: OwnerId) -> Result<(), Error> {
        let _ = owner;
        self.sdp_disconnect(handle)
    }

    /// Issues an SDP service search and attribute request.
    fn sdp_search_attributes(
        &mut self,
        handle: ConnHandle,
        pattern: &[Uuid],
        attributes: &[AttributeRange],
        max_bytes: u16,
    ) -> Result<(), Error>;

    /// Issues an SDP service search and attribute request on behalf of `owner`.
    fn sdp_search_attributes_for(
        &mut self,
        handle: ConnHandle,
        pattern: &[Uuid],
        attributes: &[AttributeRange],
        max_bytes: u16,
        owner: OwnerId,
    ) -> Result<(), Error> {
        let _ = owner;
        self.sdp_search_attributes(handle, pattern, attributes, max_bytes)
    }

    /// Continues an SDP transaction after a partial response.
    fn sdp_continue(&mut self, handle: ConnHandle) -> Result<(), Error>;

    /// Continues an SDP transaction after a partial response on behalf of
    /// `owner`.
    fn sdp_continue_for(&mut self, handle: ConnHandle, owner: OwnerId) -> Result<(), Error> {
        let _ = owner;
        self.sdp_continue(handle)
    }

    /// Returns the facade that owns `cid`, or `None` when the channel is gone.
    fn l2cap_owner(&self, cid: ChannelId) -> Option<OwnerId>;

    /// Assigns an existing channel to a facade.
    fn l2cap_set_owner(&mut self, cid: ChannelId, owner: OwnerId) -> Result<(), Error>;

    /// Opens an outbound L2CAP channel with explicit parameters.
    fn l2cap_connect_with_params(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        psm: Psm,
        params: L2capChannelParams,
    ) -> Result<ChannelId, Error>;

    /// Accepts an inbound L2CAP channel with explicit parameters.
    fn l2cap_accept_with_params(
        &mut self,
        cid: ChannelId,
        params: L2capChannelParams,
    ) -> Result<(), Error>;

    /// Rejects an inbound L2CAP channel.
    fn l2cap_reject(&mut self, cid: ChannelId, result: ConnectionResult) -> Result<(), Error>;

    /// Queues one SDU on a channel.
    fn l2cap_send(&mut self, cid: ChannelId, data: &[u8]) -> Result<(), Error>;

    /// Closes a channel.
    fn l2cap_disconnect(&mut self, cid: ChannelId) -> Result<(), Error>;

    /// Queues one synchronous packet.
    fn sco_send(&mut self, handle: ConnHandle, data: &[u8]) -> Result<(), Error>;

    /// Sets up a synchronous audio link on `handle`.
    fn setup_sco(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        params: ScoParams,
    ) -> Result<(), Error>;

    /// Accepts an inbound synchronous connection request on `handle`.
    fn accept_sco(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        params: ScoParams,
    ) -> Result<(), Error>;

    /// Rejects an inbound synchronous connection request on `handle`.
    fn reject_sco(&mut self, handle: ConnHandle, reason: HostRejectReason) -> Result<(), Error>;

    /// Disconnects the synchronous audio link on `handle`.
    fn disconnect_sco(&mut self, handle: ConnHandle) -> Result<(), Error>;
}

impl<
    const MAX_CONNECTIONS: usize,
    const MAX_L2CAP_CHANNELS: usize,
    const ACL_MTU: usize,
    const L2CAP_MTU: usize,
    const MAX_EVENTS: usize,
    const SCO_MTU: usize,
    const MAX_DEVICES: usize,
> HostOps
    for Host<
        MAX_CONNECTIONS,
        MAX_L2CAP_CHANNELS,
        ACL_MTU,
        L2CAP_MTU,
        MAX_EVENTS,
        SCO_MTU,
        MAX_DEVICES,
    >
{
    fn register_psm(&mut self, psm: Psm, policy: PsmPolicy) -> Result<(), Error> {
        Host::register_psm(self, psm, policy)
    }

    fn register_psm_for(
        &mut self,
        psm: Psm,
        owner: OwnerId,
        policy: PsmPolicy,
    ) -> Result<(), Error> {
        Host::register_psm_for(self, psm, owner, policy)
    }

    fn psm_owner(&self, psm: Psm) -> Option<OwnerId> {
        Host::psm_owner(self, psm)
    }

    fn set_psm_owner(&mut self, psm: Psm, owner: OwnerId) -> Result<(), Error> {
        Host::set_psm_owner(self, psm, owner)
    }

    fn sdp_connect(&mut self, now: Instant, handle: ConnHandle) -> Result<(), Error> {
        Host::sdp_connect(self, now, handle)
    }

    fn sdp_connect_for(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        owner: OwnerId,
    ) -> Result<(), Error> {
        Host::sdp_connect_for(self, now, handle, owner)
    }

    fn sdp_disconnect(&mut self, handle: ConnHandle) -> Result<(), Error> {
        Host::sdp_disconnect(self, handle)
    }

    fn sdp_disconnect_for(&mut self, handle: ConnHandle, owner: OwnerId) -> Result<(), Error> {
        Host::sdp_disconnect_for(self, handle, owner)
    }

    fn sdp_search_attributes(
        &mut self,
        handle: ConnHandle,
        pattern: &[Uuid],
        attributes: &[AttributeRange],
        max_bytes: u16,
    ) -> Result<(), Error> {
        Host::sdp_search_attributes(self, handle, pattern, attributes, max_bytes)
    }

    fn sdp_search_attributes_for(
        &mut self,
        handle: ConnHandle,
        pattern: &[Uuid],
        attributes: &[AttributeRange],
        max_bytes: u16,
        owner: OwnerId,
    ) -> Result<(), Error> {
        Host::sdp_search_attributes_for(self, handle, pattern, attributes, max_bytes, owner)
    }

    fn sdp_continue(&mut self, handle: ConnHandle) -> Result<(), Error> {
        Host::sdp_continue(self, handle)
    }

    fn sdp_continue_for(&mut self, handle: ConnHandle, owner: OwnerId) -> Result<(), Error> {
        Host::sdp_continue_for(self, handle, owner)
    }

    fn l2cap_owner(&self, cid: ChannelId) -> Option<OwnerId> {
        Host::l2cap_owner(self, cid)
    }

    fn l2cap_set_owner(&mut self, cid: ChannelId, owner: OwnerId) -> Result<(), Error> {
        Host::l2cap_set_owner(self, cid, owner)
    }

    fn l2cap_connect_with_params(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        psm: Psm,
        params: L2capChannelParams,
    ) -> Result<ChannelId, Error> {
        Host::l2cap_connect_with_params(self, now, handle, psm, params)
    }

    fn l2cap_accept_with_params(
        &mut self,
        cid: ChannelId,
        params: L2capChannelParams,
    ) -> Result<(), Error> {
        Host::l2cap_accept_with_params(self, cid, params)
    }

    fn l2cap_reject(&mut self, cid: ChannelId, result: ConnectionResult) -> Result<(), Error> {
        Host::l2cap_reject(self, cid, result)
    }

    fn l2cap_send(&mut self, cid: ChannelId, data: &[u8]) -> Result<(), Error> {
        Host::l2cap_send(self, cid, data)
    }

    fn l2cap_disconnect(&mut self, cid: ChannelId) -> Result<(), Error> {
        Host::l2cap_disconnect(self, cid)
    }

    fn sco_send(&mut self, handle: ConnHandle, data: &[u8]) -> Result<(), Error> {
        Host::sco_send(self, handle, data)
    }

    fn setup_sco(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        params: ScoParams,
    ) -> Result<(), Error> {
        Host::setup_sco(self, now, handle, params)
    }

    fn accept_sco(
        &mut self,
        now: Instant,
        handle: ConnHandle,
        params: ScoParams,
    ) -> Result<(), Error> {
        Host::accept_sco(self, now, handle, params)
    }

    fn reject_sco(&mut self, handle: ConnHandle, reason: HostRejectReason) -> Result<(), Error> {
        Host::reject_sco(self, handle, reason)
    }

    fn disconnect_sco(&mut self, handle: ConnHandle) -> Result<(), Error> {
        Host::disconnect_sco(self, handle)
    }
}

/// The timer surface of a profile facade.
///
/// Every standalone facade implements it, including the OBEX adapters, so a
/// driver can expire timers and aggregate deadlines without knowing the profile
/// family. The session-less cores (`SppCore`, `HfpCore`, `HspCore`) expose the same
/// methods inherently because they borrow the RFCOMM session on each call.
pub trait Timeline {
    /// Expires timers and retries deferred operations.
    fn handle_timeout(&mut self, now: Instant);

    /// Returns the next profile deadline.
    fn next_deadline(&self) -> Option<Instant>;
}

/// Registers a facade's PSM policies and assigns their owner.
///
/// The owner is the same value passed to [`RoutedHandler::new`], so registration
/// and routing cannot drift apart. A facade that shares a bearer with another
/// profile (for example an OBEX adapter over a shared RFCOMM session) registers
/// the L2CAP policy it owns and leaves the shared bearer's owner to the session.
pub trait Registrar: CoreEventHandler {
    /// Registers the facade's PSM policies and assigns each owned PSM to `owner`.
    fn register<S: HostOps>(&self, stack: &mut S, owner: OwnerId) -> Result<(), Self::Error>;
}

/// The common lifecycle shared by every profile facade.
///
/// [`Profile`] is implemented automatically for any type that consumes core
/// events, registers its PSMs, and reports timers. It does not include the
/// action surface because OBEX profiles emit their own action type instead of a
/// core [`crate::ProfileAction`].
pub trait Profile: CoreEventHandler + Registrar + Timeline {}

impl<T: CoreEventHandler + Registrar + Timeline> Profile for T {}

/// A [`Profile`] that emits core [`crate::ActionSource`] actions.
pub trait ActionProfile: Profile + ActionSource {}

impl<T: Profile + ActionSource> ActionProfile for T {}

/// A facade that accepts inbound connections.
pub trait Listening: CoreEventHandler {
    /// Starts accepting inbound channels.
    fn listen(&mut self, now: Instant) -> Result<(), Self::Error>;

    /// Returns whether the facade is accepting inbound channels.
    fn is_listening(&self) -> bool;
}

/// A [`Profile`] that accepts inbound connections.
pub trait ListeningProfile: Profile + Listening {}

impl<T: Profile + Listening> ListeningProfile for T {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ChannelId, Event, OwnerId, RoutedEvent};
    use bt_core::ConnHandle;

    struct Recorder {
        seen: u32,
    }

    impl CoreEventHandler for Recorder {
        type Error = core::convert::Infallible;

        fn handle_core_event(
            &mut self,
            _now: Instant,
            _event: &Event<'_>,
        ) -> Result<(), Self::Error> {
            self.seen += 1;
            Ok(())
        }
    }

    fn data_event() -> Event<'static> {
        Event::L2capData {
            handle: ConnHandle::new(1).unwrap(),
            cid: ChannelId::new(0x40).unwrap(),
            data: &[0x01, 0x02],
        }
    }

    #[test]
    fn dispatch_routes_owned_events_to_one_facade() {
        let now = Instant::from_micros(0);
        let mut first = Recorder { seen: 0 };
        let mut second = Recorder { seen: 0 };
        {
            let mut handlers = [
                RoutedHandler::new(OwnerId::new(1), &mut first),
                RoutedHandler::new(OwnerId::new(2), &mut second),
            ];
            let mut on_error = |_error: &dyn core::fmt::Debug| unreachable!();
            dispatch(
                now,
                RoutedEvent::new(data_event(), Some(OwnerId::new(2))),
                &mut handlers,
                &mut on_error,
            );
        }
        assert_eq!(first.seen, 0);
        assert_eq!(second.seen, 1);
    }

    #[test]
    fn dispatch_broadcasts_unowned_events() {
        let now = Instant::from_micros(0);
        let mut first = Recorder { seen: 0 };
        let mut second = Recorder { seen: 0 };
        {
            let mut handlers = [
                RoutedHandler::new(OwnerId::new(1), &mut first),
                RoutedHandler::new(OwnerId::new(2), &mut second),
            ];
            let mut on_error = |_error: &dyn core::fmt::Debug| unreachable!();
            dispatch(
                now,
                RoutedEvent::new(data_event(), None),
                &mut handlers,
                &mut on_error,
            );
        }
        assert_eq!(first.seen, 1);
        assert_eq!(second.seen, 1);
    }
}
