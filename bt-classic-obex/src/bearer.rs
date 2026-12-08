//! A bearer-neutral surface for OBEX servers.
//!
//! Profiles that accept inbound OBEX connections can be generic over
//! [`ObexBearer`] instead of owning both a full L2CAP and RFCOMM adapter.
//! The bearer owns only transport state; the profile facade owns exactly one
//! [`ObexSession`] and passes `&mut` to the bearer operations that need it.
//!
//! - [`ObexL2capTransport`] — L2CAP only.
//! - [`ObexRfcommTransport`] — shared-RFCOMM only.
//! - [`DualBearer`] — both, with the first connection winning, sharing one
//!   session across the two transports.
//!
//! Methods that do not apply to a bearer default to a no-op or `None`.

use bt_classic_core::{ChannelId, ConnHandle, Event, HostOps, Instant, OwnerId};
use bt_classic_rfcomm::{RfcommEvent, ServerChannel};

use crate::action::ObexAction;
use crate::error::Error;
use crate::l2cap::ObexL2capTransport;
use crate::profile::{ObexEvent, ObexState, ResponseSpec};
use crate::protocol::ObexSession;
use crate::rfcomm::ObexRfcommTransport;
use crate::sdp::Bearer;

/// The OBEX bearer operations used by a server facade.
pub trait ObexBearer {
    /// The [`ObexSession`] the operations act on.
    type Core;

    /// Registers the bearer's inbound L2CAP PSM, if it uses L2CAP.
    fn register_psms<S: HostOps>(
        &self,
        stack: &mut S,
        owner: OwnerId,
    ) -> Result<(), bt_classic_core::Error> {
        let _ = (stack, owner);
        Ok(())
    }

    /// Makes the bearer ready to accept inbound OBEX connections.
    fn listen(&mut self, core: &mut Self::Core, now: Instant) -> Result<(), Error>;

    /// Closes the active OBEX connection.
    fn disconnect(&mut self, core: &mut Self::Core, now: Instant) -> Result<(), Error>;

    /// Returns whether the bearer is accepting inbound connections.
    fn is_listening(&self) -> bool;

    /// Returns the OBEX session state.
    fn state(&self) -> ObexState;

    /// Returns the bearer this facade is using, when known.
    ///
    /// A single-bearer implementation always reports its bearer; a dual bearer
    /// reports the active one.
    fn bearer(&self) -> Option<Bearer>;

    /// Returns whether an OBEX connection is established.
    fn is_connected(&self, core: &Self::Core) -> bool;

    /// Returns the ACL connection handle.
    fn handle(&self) -> Option<ConnHandle>;

    /// Returns the OBEX connection identifier.
    fn connection_id(&self, core: &Self::Core) -> Option<u32>;

    /// Returns the peer's maximum OBEX packet length.
    fn peer_max_packet(&self, core: &Self::Core) -> u16;

    /// Returns the number of dropped events.
    fn events_dropped(&self, core: &Self::Core) -> u32;

    /// Returns the number of malformed packets observed.
    fn protocol_errors(&self, core: &Self::Core) -> u32;

    /// Handles a normalized core event.
    fn handle_core_event(
        &mut self,
        core: &mut Self::Core,
        now: Instant,
        event: &Event<'_>,
    ) -> Result<(), Error>;

    /// Consumes an RFCOMM event from the application's shared session.
    fn handle_rfcomm_event(
        &mut self,
        core: &mut Self::Core,
        now: Instant,
        event: &RfcommEvent<'_>,
    ) -> Result<(), Error> {
        let _ = (core, now, event);
        Ok(())
    }

    /// Advances time-based state.
    fn handle_timeout(&mut self, core: &mut Self::Core, now: Instant);

    /// Returns the next timer deadline.
    fn next_deadline(&self, core: &Self::Core) -> Option<Instant>;

    /// Returns the next action to apply.
    fn poll_action<'a>(&'a mut self, core: &'a mut Self::Core) -> Option<ObexAction<'a>>;

    /// Commits or retries the RFCOMM send most recently returned by
    /// [`Self::poll_action`].
    fn send_complete(
        &mut self,
        core: &mut Self::Core,
        result: Result<(), bt_classic_rfcomm::Error>,
    ) {
        let _ = (core, result);
    }

    /// Returns whether an application event is queued.
    fn has_event(&self, core: &Self::Core) -> bool;

    /// Returns the next application event.
    fn poll_event<'a>(&'a mut self, core: &'a mut Self::Core) -> Option<ObexEvent<'a>>;

    /// Answers the current request with an explicit response header set.
    fn respond_with(
        &mut self,
        core: &mut Self::Core,
        now: Instant,
        spec: ResponseSpec<'_>,
    ) -> Result<(), Error>;

    /// Returns the local L2CAP PSM, when this bearer uses L2CAP.
    fn l2cap_psm(&self) -> Option<u16> {
        None
    }

    /// Returns the RFCOMM server channel, when this bearer uses RFCOMM.
    fn rfcomm_server_channel(&self) -> Option<ServerChannel> {
        None
    }

    /// Returns the local L2CAP channel for the L2CAP bearer.
    fn channel(&self) -> Option<ChannelId> {
        None
    }

    /// Returns the local RFCOMM DLCI for the RFCOMM bearer.
    fn dlci(&self) -> Option<u8> {
        None
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> ObexBearer for ObexL2capTransport<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    type Core = ObexSession<PACKET, BODY, EVENTS, OUT>;

    fn register_psms<S: HostOps>(
        &self,
        stack: &mut S,
        owner: OwnerId,
    ) -> Result<(), bt_classic_core::Error> {
        ObexL2capTransport::register_psms(self, stack, owner)
    }

    fn listen(&mut self, core: &mut Self::Core, now: Instant) -> Result<(), Error> {
        ObexL2capTransport::listen(self, core, now)
    }

    fn disconnect(&mut self, core: &mut Self::Core, now: Instant) -> Result<(), Error> {
        ObexL2capTransport::disconnect(self, core, now)
    }

    fn is_listening(&self) -> bool {
        ObexL2capTransport::is_listening(self)
    }

    fn state(&self) -> ObexState {
        ObexL2capTransport::state(self)
    }

    fn bearer(&self) -> Option<Bearer> {
        Some(Bearer::L2cap {
            psm: ObexL2capTransport::psm(self),
        })
    }

    fn is_connected(&self, core: &Self::Core) -> bool {
        ObexL2capTransport::is_connected(self, core)
    }

    fn handle(&self) -> Option<ConnHandle> {
        ObexL2capTransport::handle(self)
    }

    fn connection_id(&self, core: &Self::Core) -> Option<u32> {
        ObexL2capTransport::connection_id(self, core)
    }

    fn peer_max_packet(&self, core: &Self::Core) -> u16 {
        ObexL2capTransport::peer_max_packet(self, core)
    }

    fn events_dropped(&self, core: &Self::Core) -> u32 {
        ObexL2capTransport::events_dropped(self, core)
    }

    fn protocol_errors(&self, core: &Self::Core) -> u32 {
        ObexL2capTransport::protocol_errors(self, core)
    }

    fn handle_core_event(
        &mut self,
        core: &mut Self::Core,
        now: Instant,
        event: &Event<'_>,
    ) -> Result<(), Error> {
        ObexL2capTransport::handle_core_event(self, core, now, event)
    }

    fn handle_timeout(&mut self, core: &mut Self::Core, now: Instant) {
        ObexL2capTransport::handle_timeout(self, core, now);
    }

    fn next_deadline(&self, core: &Self::Core) -> Option<Instant> {
        ObexL2capTransport::next_deadline(self, core)
    }

    fn poll_action<'a>(&'a mut self, core: &'a mut Self::Core) -> Option<ObexAction<'a>> {
        ObexL2capTransport::poll_action(self, core).map(ObexAction::L2cap)
    }

    fn has_event(&self, core: &Self::Core) -> bool {
        ObexL2capTransport::has_event(self, core)
    }

    fn poll_event<'a>(&'a mut self, core: &'a mut Self::Core) -> Option<ObexEvent<'a>> {
        ObexL2capTransport::poll_event(self, core)
    }

    fn respond_with(
        &mut self,
        core: &mut Self::Core,
        now: Instant,
        spec: ResponseSpec<'_>,
    ) -> Result<(), Error> {
        ObexL2capTransport::respond_with(self, core, now, spec)
    }

    fn l2cap_psm(&self) -> Option<u16> {
        Some(ObexL2capTransport::psm(self))
    }

    fn channel(&self) -> Option<ChannelId> {
        ObexL2capTransport::channel(self)
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> ObexBearer for ObexRfcommTransport<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    type Core = ObexSession<PACKET, BODY, EVENTS, OUT>;

    fn listen(&mut self, core: &mut Self::Core, now: Instant) -> Result<(), Error> {
        ObexRfcommTransport::listen(self, core, now)
    }

    fn disconnect(&mut self, core: &mut Self::Core, now: Instant) -> Result<(), Error> {
        ObexRfcommTransport::disconnect(self, core, now)
    }

    fn is_listening(&self) -> bool {
        ObexRfcommTransport::is_listening(self)
    }

    fn state(&self) -> ObexState {
        ObexRfcommTransport::state(self)
    }

    fn bearer(&self) -> Option<Bearer> {
        Some(Bearer::Rfcomm {
            server_channel: ObexRfcommTransport::config(self).server_channel,
        })
    }

    fn is_connected(&self, core: &Self::Core) -> bool {
        ObexRfcommTransport::is_connected(self, core)
    }

    fn handle(&self) -> Option<ConnHandle> {
        ObexRfcommTransport::handle(self)
    }

    fn connection_id(&self, core: &Self::Core) -> Option<u32> {
        ObexRfcommTransport::connection_id(self, core)
    }

    fn peer_max_packet(&self, core: &Self::Core) -> u16 {
        ObexRfcommTransport::peer_max_packet(self, core)
    }

    fn events_dropped(&self, core: &Self::Core) -> u32 {
        ObexRfcommTransport::events_dropped(self, core)
    }

    fn protocol_errors(&self, core: &Self::Core) -> u32 {
        ObexRfcommTransport::protocol_errors(self, core)
    }

    fn handle_core_event(
        &mut self,
        core: &mut Self::Core,
        now: Instant,
        event: &Event<'_>,
    ) -> Result<(), Error> {
        ObexRfcommTransport::handle_core_event(self, core, now, event)
    }

    fn handle_rfcomm_event(
        &mut self,
        core: &mut Self::Core,
        now: Instant,
        event: &RfcommEvent<'_>,
    ) -> Result<(), Error> {
        ObexRfcommTransport::handle_rfcomm_event(self, core, now, event)
    }

    fn handle_timeout(&mut self, core: &mut Self::Core, now: Instant) {
        ObexRfcommTransport::handle_timeout(self, core, now);
    }

    fn next_deadline(&self, core: &Self::Core) -> Option<Instant> {
        ObexRfcommTransport::next_deadline(self, core)
    }

    fn poll_action<'a>(&'a mut self, core: &'a mut Self::Core) -> Option<ObexAction<'a>> {
        ObexRfcommTransport::poll_action(self, core)
    }

    fn send_complete(
        &mut self,
        core: &mut Self::Core,
        result: Result<(), bt_classic_rfcomm::Error>,
    ) {
        ObexRfcommTransport::send_complete(self, core, result);
    }

    fn has_event(&self, core: &Self::Core) -> bool {
        ObexRfcommTransport::has_event(self, core)
    }

    fn poll_event<'a>(&'a mut self, core: &'a mut Self::Core) -> Option<ObexEvent<'a>> {
        ObexRfcommTransport::poll_event(self, core)
    }

    fn respond_with(
        &mut self,
        core: &mut Self::Core,
        now: Instant,
        spec: ResponseSpec<'_>,
    ) -> Result<(), Error> {
        ObexRfcommTransport::respond_with(self, core, now, spec)
    }

    fn rfcomm_server_channel(&self) -> Option<ServerChannel> {
        Some(ObexRfcommTransport::config(self).server_channel)
    }

    fn dlci(&self) -> Option<u8> {
        ObexRfcommTransport::dlci(self)
    }
}

/// An OBEX server that accepts L2CAP and RFCOMM connections on one facade.
///
/// The first bearer to connect wins. An RFCOMM DLC that arrives on the OBEX
/// server channel while L2CAP is active is rejected cleanly. Both transports
/// share the single `ObexSession` supplied by the profile facade.
pub struct DualBearer<
    const PACKET: usize = 512,
    const BODY: usize = 512,
    const ACTIONS: usize = 8,
    const EVENTS: usize = 8,
    const OUT: usize = 4,
> {
    l2cap: ObexL2capTransport<PACKET, BODY, ACTIONS, EVENTS, OUT>,
    rfcomm: ObexRfcommTransport<PACKET, BODY, ACTIONS, EVENTS, OUT>,
    active: Option<Bearer>,
}

/// A [`DualBearer`] with the default capacities.
pub type DefaultDualBearer = DualBearer<512, 512, 8, 8, 4>;

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> DualBearer<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    /// Creates a dual-bearer adapter from its two bearer transports.
    #[must_use]
    pub const fn new(
        l2cap: ObexL2capTransport<PACKET, BODY, ACTIONS, EVENTS, OUT>,
        rfcomm: ObexRfcommTransport<PACKET, BODY, ACTIONS, EVENTS, OUT>,
    ) -> Self {
        Self {
            l2cap,
            rfcomm,
            active: None,
        }
    }
}

impl<
    const PACKET: usize,
    const BODY: usize,
    const ACTIONS: usize,
    const EVENTS: usize,
    const OUT: usize,
> ObexBearer for DualBearer<PACKET, BODY, ACTIONS, EVENTS, OUT>
{
    type Core = ObexSession<PACKET, BODY, EVENTS, OUT>;

    fn register_psms<S: HostOps>(
        &self,
        stack: &mut S,
        owner: OwnerId,
    ) -> Result<(), bt_classic_core::Error> {
        ObexL2capTransport::register_psms(&self.l2cap, stack, owner)
    }

    fn listen(&mut self, core: &mut Self::Core, now: Instant) -> Result<(), Error> {
        ObexL2capTransport::listen(&mut self.l2cap, core, now)?;
        ObexRfcommTransport::listen(&mut self.rfcomm, core, now)?;
        Ok(())
    }

    fn disconnect(&mut self, core: &mut Self::Core, now: Instant) -> Result<(), Error> {
        match self.active {
            Some(Bearer::L2cap { .. }) => {
                ObexL2capTransport::disconnect(&mut self.l2cap, core, now)?
            }
            Some(Bearer::Rfcomm { .. }) => {
                ObexRfcommTransport::disconnect(&mut self.rfcomm, core, now)?
            }
            None => {
                ObexL2capTransport::disconnect(&mut self.l2cap, core, now)?;
                ObexRfcommTransport::disconnect(&mut self.rfcomm, core, now)?;
            }
        }
        Ok(())
    }

    fn is_listening(&self) -> bool {
        ObexL2capTransport::is_listening(&self.l2cap)
            || ObexRfcommTransport::is_listening(&self.rfcomm)
    }

    fn state(&self) -> ObexState {
        match self.active {
            Some(Bearer::L2cap { .. }) => ObexL2capTransport::state(&self.l2cap),
            Some(Bearer::Rfcomm { .. }) => ObexRfcommTransport::state(&self.rfcomm),
            None => {
                if ObexL2capTransport::state(&self.l2cap) == ObexState::Listening
                    || ObexRfcommTransport::state(&self.rfcomm) == ObexState::Listening
                {
                    ObexState::Listening
                } else {
                    ObexL2capTransport::state(&self.l2cap)
                }
            }
        }
    }

    fn bearer(&self) -> Option<Bearer> {
        self.active
    }

    fn is_connected(&self, core: &Self::Core) -> bool {
        match self.active {
            Some(Bearer::L2cap { .. }) => ObexL2capTransport::is_connected(&self.l2cap, core),
            Some(Bearer::Rfcomm { .. }) => ObexRfcommTransport::is_connected(&self.rfcomm, core),
            None => false,
        }
    }

    fn handle(&self) -> Option<ConnHandle> {
        match self.active {
            Some(Bearer::L2cap { .. }) => ObexL2capTransport::handle(&self.l2cap),
            Some(Bearer::Rfcomm { .. }) => ObexRfcommTransport::handle(&self.rfcomm),
            None => ObexL2capTransport::handle(&self.l2cap)
                .or(ObexRfcommTransport::handle(&self.rfcomm)),
        }
    }

    fn connection_id(&self, core: &Self::Core) -> Option<u32> {
        match self.active {
            Some(Bearer::L2cap { .. }) => ObexL2capTransport::connection_id(&self.l2cap, core),
            Some(Bearer::Rfcomm { .. }) => ObexRfcommTransport::connection_id(&self.rfcomm, core),
            None => None,
        }
    }

    fn peer_max_packet(&self, core: &Self::Core) -> u16 {
        match self.active {
            Some(Bearer::L2cap { .. }) => ObexL2capTransport::peer_max_packet(&self.l2cap, core),
            Some(Bearer::Rfcomm { .. }) => ObexRfcommTransport::peer_max_packet(&self.rfcomm, core),
            None => 0,
        }
    }

    fn events_dropped(&self, core: &Self::Core) -> u32 {
        core.events_dropped()
    }

    fn protocol_errors(&self, core: &Self::Core) -> u32 {
        core.protocol_errors()
    }

    fn handle_core_event(
        &mut self,
        core: &mut Self::Core,
        now: Instant,
        event: &Event<'_>,
    ) -> Result<(), Error> {
        // Link events go to both transports so whichever bearer arrives first
        // sees the correct link state. Once a bearer is active, L2CAP events
        // are hidden from RFCOMM and vice versa.
        if !matches!(self.active, Some(Bearer::Rfcomm { .. })) || event.link().is_some() {
            ObexL2capTransport::handle_core_event(&mut self.l2cap, core, now, event)?;
        }
        if !matches!(self.active, Some(Bearer::L2cap { .. })) || event.link().is_some() {
            ObexRfcommTransport::handle_core_event(&mut self.rfcomm, core, now, event)?;
        }
        Ok(())
    }

    fn handle_rfcomm_event(
        &mut self,
        core: &mut Self::Core,
        now: Instant,
        event: &RfcommEvent<'_>,
    ) -> Result<(), Error> {
        if matches!(self.active, Some(Bearer::L2cap { .. })) {
            if let RfcommEvent::Incoming { dlci, .. } = event {
                ObexRfcommTransport::reject_dlci(&mut self.rfcomm, *dlci)?;
            }
            return Ok(());
        }
        ObexRfcommTransport::handle_rfcomm_event(&mut self.rfcomm, core, now, event)
    }

    fn handle_timeout(&mut self, core: &mut Self::Core, now: Instant) {
        ObexL2capTransport::handle_timeout(&mut self.l2cap, core, now);
        ObexRfcommTransport::handle_timeout(&mut self.rfcomm, core, now);
    }

    fn next_deadline(&self, core: &Self::Core) -> Option<Instant> {
        core.next_deadline()
    }

    fn poll_action<'a>(&'a mut self, core: &'a mut Self::Core) -> Option<ObexAction<'a>> {
        match self.active {
            Some(Bearer::L2cap { .. }) => {
                return ObexL2capTransport::poll_action(&mut self.l2cap, core)
                    .map(ObexAction::L2cap);
            }
            Some(Bearer::Rfcomm { .. }) => {
                return ObexRfcommTransport::poll_action(&mut self.rfcomm, core);
            }
            None => {}
        }
        if ObexL2capTransport::has_action(&self.l2cap, core) {
            return ObexL2capTransport::poll_action(&mut self.l2cap, core).map(ObexAction::L2cap);
        }
        ObexRfcommTransport::poll_action(&mut self.rfcomm, core)
    }

    fn send_complete(
        &mut self,
        core: &mut Self::Core,
        result: Result<(), bt_classic_rfcomm::Error>,
    ) {
        ObexRfcommTransport::send_complete(&mut self.rfcomm, core, result);
    }

    fn has_event(&self, core: &Self::Core) -> bool {
        core.has_event()
    }

    fn poll_event<'a>(&'a mut self, core: &'a mut Self::Core) -> Option<ObexEvent<'a>> {
        #[derive(Clone, Copy)]
        enum Source {
            L2cap,
            Rfcomm,
        }

        let server_channel = ObexRfcommTransport::config(&self.rfcomm).server_channel;
        let l2cap_psm = ObexL2capTransport::psm(&self.l2cap);
        let source = match self.active {
            Some(Bearer::L2cap { .. }) => Source::L2cap,
            Some(Bearer::Rfcomm { .. }) => Source::Rfcomm,
            // The transports share one session, so `core.is_connected()` cannot
            // tell them apart. Use the transport-local channel/DLC state.
            None if ObexL2capTransport::channel(&self.l2cap).is_some() => Source::L2cap,
            None if ObexRfcommTransport::dlci(&self.rfcomm).is_some() => Source::Rfcomm,
            None if core.has_event() => {
                if ObexL2capTransport::handle(&self.l2cap).is_some() {
                    Source::L2cap
                } else {
                    Source::Rfcomm
                }
            }
            None => return None,
        };
        let event = match source {
            Source::L2cap => ObexL2capTransport::poll_event(&mut self.l2cap, core)?,
            Source::Rfcomm => ObexRfcommTransport::poll_event(&mut self.rfcomm, core)?,
        };
        if matches!(event, ObexEvent::Connected { .. }) {
            self.active = Some(match source {
                Source::L2cap => Bearer::L2cap { psm: l2cap_psm },
                Source::Rfcomm => Bearer::Rfcomm { server_channel },
            });
        } else if matches!(event, ObexEvent::Disconnected { .. }) {
            self.active = None;
        }
        Some(event)
    }

    fn respond_with(
        &mut self,
        core: &mut Self::Core,
        now: Instant,
        spec: ResponseSpec<'_>,
    ) -> Result<(), Error> {
        match self.active {
            Some(Bearer::L2cap { .. }) => {
                ObexL2capTransport::respond_with(&mut self.l2cap, core, now, spec)
            }
            Some(Bearer::Rfcomm { .. }) => {
                ObexRfcommTransport::respond_with(&mut self.rfcomm, core, now, spec)
            }
            None => Err(Error::UnexpectedState),
        }
    }

    fn l2cap_psm(&self) -> Option<u16> {
        Some(ObexL2capTransport::psm(&self.l2cap))
    }

    fn rfcomm_server_channel(&self) -> Option<ServerChannel> {
        Some(ObexRfcommTransport::config(&self.rfcomm).server_channel)
    }

    fn channel(&self) -> Option<ChannelId> {
        ObexL2capTransport::channel(&self.l2cap)
    }

    fn dlci(&self) -> Option<u8> {
        ObexRfcommTransport::dlci(&self.rfcomm)
    }
}
