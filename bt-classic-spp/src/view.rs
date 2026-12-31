//! A borrowed view of [`SppCore`] over a shared RFCOMM session.
//!
//! [`SppCore`] is session-less so a composed stack can share one multiplexer
//! with HFP, HSP, and the OBEX profiles. [`SppView`] pairs the core with the
//! caller's session so control and data methods can be called without passing
//! the foreground session on every call.

use bt_classic_rfcomm::{RfcommSession, ServerChannel};
use bt_core::{BdAddr, Instant};

use crate::error::Error;
use crate::profile::{SppEvent, SppState};
use crate::shared::SppCore;

/// A view of the SPP core sharing the caller's RFCOMM session.
///
/// The view borrows the facade and the session together, so the application can
/// drive SPP control and data transfer without touching the multiplexer.
pub struct SppView<
    's,
    const RFCOMM_DLCS: usize,
    const RFCOMM_TX_CAPACITY: usize,
    const RFCOMM_RX_BACKLOG: usize,
    const RFCOMM_EVENTS: usize,
    const SPP_EVENTS: usize,
> {
    core: &'s mut SppCore<SPP_EVENTS>,
    rfcomm:
        &'s mut RfcommSession<RFCOMM_DLCS, RFCOMM_TX_CAPACITY, RFCOMM_RX_BACKLOG, RFCOMM_EVENTS>,
}

impl<
    's,
    const RFCOMM_DLCS: usize,
    const RFCOMM_TX_CAPACITY: usize,
    const RFCOMM_RX_BACKLOG: usize,
    const RFCOMM_EVENTS: usize,
    const SPP_EVENTS: usize,
> SppView<'s, RFCOMM_DLCS, RFCOMM_TX_CAPACITY, RFCOMM_RX_BACKLOG, RFCOMM_EVENTS, SPP_EVENTS>
{
    /// Borrows `core` together with `rfcomm`.
    pub fn new(
        core: &'s mut SppCore<SPP_EVENTS>,
        rfcomm: &'s mut RfcommSession<
            RFCOMM_DLCS,
            RFCOMM_TX_CAPACITY,
            RFCOMM_RX_BACKLOG,
            RFCOMM_EVENTS,
        >,
    ) -> Self {
        Self { core, rfcomm }
    }

    /// Returns the current SPP state.
    #[must_use]
    pub fn state(&self) -> SppState {
        self.core.state()
    }

    /// Returns the open RFCOMM DLCI.
    #[must_use]
    pub fn dlci(&self) -> Option<u8> {
        self.core.dlci()
    }

    /// Returns whether the serial-port data channel is open.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.core.is_connected()
    }

    /// Returns whether the server is listening.
    #[must_use]
    pub fn is_listening(&self) -> bool {
        self.core.is_listening()
    }

    /// Returns whether the transmit buffer has no queued bytes.
    #[must_use]
    pub fn tx_is_empty(&self) -> bool {
        self.core.tx_is_empty(self.rfcomm)
    }

    /// Returns the number of events dropped because the queue was full.
    #[must_use]
    pub const fn events_dropped(&self) -> u32 {
        self.core.events_dropped()
    }

    /// Returns the next SPP application event.
    pub fn poll_event(&mut self) -> Option<SppEvent<'_>> {
        self.core.poll_event()
    }

    /// Connects to the Serial Port service at `addr`.
    pub fn connect(&mut self, now: Instant, addr: BdAddr) -> Result<(), Error> {
        self.core.connect(now, addr, self.rfcomm)
    }

    /// Connects to `server_channel` at `addr` without SDP discovery.
    pub fn connect_channel(
        &mut self,
        now: Instant,
        addr: BdAddr,
        server_channel: ServerChannel,
    ) -> Result<(), Error> {
        self.core
            .connect_channel(now, addr, server_channel, self.rfcomm)
    }

    /// Listens for an inbound Serial Port connection.
    pub fn listen(&mut self, now: Instant) -> Result<(), Error> {
        self.core.listen(now, self.rfcomm)
    }

    /// Accepts an inbound data channel.
    pub fn accept(&mut self, now: Instant, dlci: u8) -> Result<(), Error> {
        self.core.accept(now, dlci, self.rfcomm)
    }

    /// Rejects an inbound data channel.
    pub fn reject(&mut self, now: Instant, dlci: u8) -> Result<(), Error> {
        self.core.reject(now, dlci, self.rfcomm)
    }

    /// Queues bytes for transmission.
    pub fn send(&mut self, data: &[u8]) -> Result<usize, Error> {
        self.core.send(data, self.rfcomm)
    }

    /// Closes the data channel.
    pub fn close(&mut self, now: Instant) -> Result<(), Error> {
        self.core.close(now, self.rfcomm)
    }

    /// Closes the data channel and the multiplexer.
    pub fn disconnect(&mut self, now: Instant) -> Result<(), Error> {
        self.core.disconnect(now, self.rfcomm)
    }
}
