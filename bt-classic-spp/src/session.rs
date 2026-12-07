//! The sans-IO Serial Port Profile serial-port facade.
//!
//! One [`Spp`] owns one RFCOMM multiplexer and one serial-port session. A
//! client discovers the peer's Serial Port service over SDP, opens the RFCOMM
//! DLC on the advertised server channel, and exchanges a byte stream. A server
//! listens on its configured server channel, accepts an inbound DLC, and
//! exposes the same byte stream.
//!
//! The facade returns [`bt_classic_core::L2capAction`] values for SDP, L2CAP,
//! and RFCOMM operations. Actions must be delivered before polling again.
//!
//! Applications that share one RFCOMM multiplexer across profiles use
//! [`SppCore`](crate::SppCore) instead; it borrows the session on every call.
//!
//! Applications that share one RFCOMM multiplexer across profiles use
//! [`SppCore`] instead; it borrows the session on every call.

use bt_classic_core::{
    BdAddr, ConnHandle, CoreEventHandler, Event, Instant, L2capAction, Listening, OwnerId,
    Registrar, StackOps, Timeline, assign_owner,
};
use bt_classic_rfcomm::{RfcommEvent, RfcommSession};

use crate::error::Error;
use crate::profile::{SppConfig, SppEvent, SppState};
use crate::shared::SppCore;

/// A sans-IO Serial Port Profile serial port.
///
/// `MAX_DLCS` bounds the RFCOMM data channels (one is used by an idle or
/// connected serial port), `TX_CAPACITY` bounds the bytes queued for
/// transmission, `RX_BACKLOG` bounds the bytes waiting to be parsed from L2CAP,
/// and `MAX_EVENTS` bounds both the RFCOMM and application event queues.
pub struct Spp<
    const MAX_DLCS: usize = 2,
    const TX_CAPACITY: usize = 1024,
    const RX_BACKLOG: usize = 1024,
    const MAX_EVENTS: usize = 16,
> {
    core: SppCore<MAX_EVENTS>,
    rfcomm: RfcommSession<MAX_DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>,
}

/// The default SPP serial-port capacities.
pub type DefaultSpp = Spp<2, 1024, 1024, 16>;

impl<
    const MAX_DLCS: usize,
    const TX_CAPACITY: usize,
    const RX_BACKLOG: usize,
    const MAX_EVENTS: usize,
> bt_classic_core::ActionSource for Spp<MAX_DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>
{
    type Action<'a>
        = L2capAction<'a>
    where
        Self: 'a;

    fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        Spp::poll_action(self)
    }
}

impl<
    const MAX_DLCS: usize,
    const TX_CAPACITY: usize,
    const RX_BACKLOG: usize,
    const MAX_EVENTS: usize,
> Spp<MAX_DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>
{
    /// Creates a serial port with the given configuration.
    pub fn new(config: SppConfig) -> Result<Self, Error> {
        config.validate()?;
        let rfcomm = RfcommSession::new(config.rfcomm)?;
        let core = SppCore::new(config)?;
        Ok(Self { core, rfcomm })
    }

    /// Returns the configuration.
    #[must_use]
    pub const fn config(&self) -> SppConfig {
        self.core.config()
    }

    /// Returns the current state.
    #[must_use]
    pub const fn state(&self) -> SppState {
        self.core.state()
    }

    /// Returns the bound ACL connection handle.
    #[must_use]
    pub const fn handle(&self) -> Option<ConnHandle> {
        self.core.handle()
    }

    /// Returns the peer address, once known.
    #[must_use]
    pub const fn peer_addr(&self) -> Option<BdAddr> {
        self.core.peer_addr()
    }

    /// Returns the open RFCOMM DLCI.
    #[must_use]
    pub const fn dlci(&self) -> Option<u8> {
        self.core.dlci()
    }

    /// Returns whether the serial-port data channel is open.
    #[must_use]
    pub const fn is_connected(&self) -> bool {
        self.core.is_connected()
    }

    /// Returns whether the server is listening for an inbound connection.
    #[must_use]
    pub const fn is_listening(&self) -> bool {
        self.core.is_listening()
    }

    /// Returns the number of events dropped because the queue was full.
    #[must_use]
    pub const fn events_dropped(&self) -> u32 {
        self.core.events_dropped()
    }

    /// Returns the number of malformed frames or connection attempts observed.
    #[must_use]
    pub const fn protocol_errors(&self) -> u32 {
        self.core
            .protocol_errors()
            .saturating_add(self.rfcomm.protocol_errors())
    }

    /// Registers the RFCOMM PSM with the session's policy.
    ///
    /// Call this after `Event::Ready`. The server leaves acceptance to the
    /// session, so [`SppConfig::rfcomm`] controls whether an inbound DLC is
    /// accepted automatically or reported as [`SppEvent::Incoming`].
    pub fn register_psms(
        &self,
        stack: &mut impl bt_classic_core::StackOps,
    ) -> Result<(), bt_classic_core::Error> {
        self.rfcomm.register_psms(stack)
    }

    /// Connects to the Serial Port service at `addr`.
    pub fn connect(&mut self, now: Instant, addr: BdAddr) -> Result<(), Error> {
        self.core.connect(now, addr, &mut self.rfcomm)?;
        self.drain_rfcomm(now);
        Ok(())
    }

    /// Connects to `server_channel` at `addr` without SDP discovery.
    pub fn connect_channel(
        &mut self,
        now: Instant,
        addr: BdAddr,
        server_channel: u8,
    ) -> Result<(), Error> {
        self.core
            .connect_channel(now, addr, server_channel, &mut self.rfcomm)?;
        self.drain_rfcomm(now);
        Ok(())
    }

    /// Listens for an inbound Serial Port connection on the configured channel.
    pub fn listen(&mut self, now: Instant) -> Result<(), Error> {
        self.core.listen(now, &mut self.rfcomm)?;
        self.drain_rfcomm(now);
        Ok(())
    }

    /// Accepts a data channel reported with [`SppEvent::Incoming`].
    pub fn accept(&mut self, now: Instant, dlci: u8) -> Result<(), Error> {
        self.core.accept(now, dlci, &mut self.rfcomm)?;
        self.drain_rfcomm(now);
        Ok(())
    }

    /// Rejects a data channel reported with [`SppEvent::Incoming`].
    pub fn reject(&mut self, now: Instant, dlci: u8) -> Result<(), Error> {
        self.core.reject(now, dlci, &mut self.rfcomm)?;
        self.drain_rfcomm(now);
        Ok(())
    }

    /// Queues bytes for transmission.
    pub fn send(&mut self, data: &[u8]) -> Result<usize, Error> {
        self.core.send(data, &mut self.rfcomm)
    }

    /// Returns whether the transmit buffer has no queued bytes.
    #[must_use]
    pub fn tx_is_empty(&self) -> bool {
        self.core.tx_is_empty(&self.rfcomm)
    }

    /// Closes the data channel but leaves the RFCOMM multiplexer open.
    pub fn close(&mut self, now: Instant) -> Result<(), Error> {
        self.core.close(now, &mut self.rfcomm)?;
        self.drain_rfcomm(now);
        Ok(())
    }

    /// Closes the data channel, the RFCOMM multiplexer, and the L2CAP channel.
    pub fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
        let result = self.core.disconnect(now, &mut self.rfcomm);
        self.drain_rfcomm(now);
        result
    }

    /// Returns the next queued action.
    pub fn poll_action(&mut self) -> Option<L2capAction<'_>> {
        if let Some(action) = self.core.poll_action() {
            return Some(action);
        }
        self.rfcomm.poll_action()
    }

    /// Returns whether an action is queued.
    #[must_use]
    pub fn has_action(&self) -> bool {
        self.core.has_action() || self.rfcomm.has_action()
    }

    /// Returns the next application event.
    pub fn poll_event(&mut self) -> Option<SppEvent<'_>> {
        self.core.poll_event()
    }

    /// Consumes one core event.
    pub fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Error> {
        let result = self.rfcomm.handle_core_event(now, event);
        self.drain_rfcomm(now);
        if let Err(error) = result {
            let error = Error::Rfcomm(error);
            self.core.push_error(error);
            return Err(error);
        }

        if let Some(bt_classic_core::L2capEvent::TxReady { cid }) = event.l2cap()
            && self.rfcomm.cid() == Some(cid)
        {
            self.core.handle_tx_ready();
        }

        self.core.handle_core_event(now, event, &mut self.rfcomm)
    }

    /// Expires timers and retries outstanding RFCOMM procedures.
    pub fn handle_timeout(&mut self, now: Instant) {
        self.rfcomm.handle_timeout(now);
        self.drain_rfcomm(now);
        self.core.handle_timeout(now);
    }

    /// Returns the next deadline.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        self.rfcomm.next_deadline()
    }

    #[allow(clippy::while_let_loop)]
    fn drain_rfcomm(&mut self, now: Instant) {
        loop {
            let Some(event) = self.rfcomm.poll_event() else {
                break;
            };
            let incoming = match event {
                RfcommEvent::Incoming {
                    handle,
                    dlci,
                    server_channel,
                } => Some((handle, dlci, server_channel)),
                _ => None,
            };
            // `handle_rfcomm_event` copies data before touching the core, so
            // the event borrow ends before the session is accepted into.
            if let Err(error) = self.core.handle_rfcomm_event(now, &event) {
                self.core.push_error(error);
            }
            if let Some((handle, dlci, server_channel)) = incoming {
                if self.core.config().rfcomm.auto_accept {
                    if let Err(error) = self.rfcomm.accept(now, dlci) {
                        self.core.push_error(Error::Rfcomm(error));
                    }
                } else {
                    self.core.handle_incoming(now, handle, dlci, server_channel);
                }
            }
        }
    }
}

impl<
    const MAX_DLCS: usize,
    const TX_CAPACITY: usize,
    const RX_BACKLOG: usize,
    const MAX_EVENTS: usize,
> CoreEventHandler for Spp<MAX_DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>
{
    type Error = Error;

    fn handle_core_event(&mut self, now: Instant, event: &Event<'_>) -> Result<(), Self::Error> {
        Spp::handle_core_event(self, now, event)
    }
}

impl<
    const MAX_DLCS: usize,
    const TX_CAPACITY: usize,
    const RX_BACKLOG: usize,
    const MAX_EVENTS: usize,
> Registrar for Spp<MAX_DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>
{
    fn register<S: StackOps>(&self, stack: &mut S, owner: OwnerId) -> Result<(), Error> {
        self.register_psms(stack)?;
        assign_owner(stack, bt_classic_rfcomm::PSM, owner)?;
        Ok(())
    }
}

impl<
    const MAX_DLCS: usize,
    const TX_CAPACITY: usize,
    const RX_BACKLOG: usize,
    const MAX_EVENTS: usize,
> Timeline for Spp<MAX_DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>
{
    fn handle_timeout(&mut self, now: Instant) {
        Spp::handle_timeout(self, now);
    }

    fn next_deadline(&self) -> Option<Instant> {
        Spp::next_deadline(self)
    }
}

impl<
    const MAX_DLCS: usize,
    const TX_CAPACITY: usize,
    const RX_BACKLOG: usize,
    const MAX_EVENTS: usize,
> Listening for Spp<MAX_DLCS, TX_CAPACITY, RX_BACKLOG, MAX_EVENTS>
{
    fn listen(&mut self, now: Instant) -> Result<(), Error> {
        Spp::listen(self, now)
    }

    fn is_listening(&self) -> bool {
        Spp::is_listening(self)
    }
}
