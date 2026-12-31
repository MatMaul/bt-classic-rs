//! The session-less HSP core used by composed applications.

use bt_classic_core::Event;
use bt_classic_core::pcm::PcmBuffers;
use bt_classic_rfcomm::{RfcommEvent, RfcommSession, ServerChannel};
use bt_core::{BdAddr, ConnHandle, Instant};

use crate::session::Engine;
use crate::{
    DEFAULT_MAX_EVENTS, DEFAULT_SCO_PACKET, Error, HspAction, HspConfig, HspEvent, HspRole,
    HspState,
};

/// An HSP engine without an owned RFCOMM session.
///
/// The caller owns the shared [`bt_classic_rfcomm::RfcommSession`] and passes it
/// to the session operations. This lets a composed application route one
/// multiplexer across HSP, HFP, SPP, and the OBEX profiles.
///
/// The role is fixed at construction with [`HspRole`]. Use
/// [`HspAudioGateway`](crate::HspAudioGateway) or
/// [`HspHeadset`](crate::HspHeadset) when a dedicated session is acceptable.
pub struct HspCore<
    'a,
    const SCO_PACKET: usize = DEFAULT_SCO_PACKET,
    const EVENTS: usize = DEFAULT_MAX_EVENTS,
> {
    pub(crate) engine: Engine<'a, SCO_PACKET, EVENTS>,
}

impl<'a, const SCO_PACKET: usize, const EVENTS: usize> HspCore<'a, SCO_PACKET, EVENTS> {
    /// Creates an HSP core over caller-provided PCM rings.
    pub fn new(role: HspRole, config: HspConfig, pcm: PcmBuffers<'a, u8>) -> Result<Self, Error> {
        Ok(Self {
            engine: Engine::new(role, config, pcm)?,
        })
    }

    /// Starts discovery to the peer at `addr`.
    pub fn connect(&mut self, now: Instant, addr: BdAddr) -> Result<(), Error> {
        self.engine.connect(now, addr)
    }

    /// Starts listening on the configured RFCOMM server channel.
    pub fn listen<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        now: Instant,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        self.engine.listen(now, rfcomm)
    }

    /// Consumes one core event.
    pub fn handle_core_event<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        now: Instant,
        event: &Event<'_>,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        self.engine.handle_core_event(now, event, rfcomm)
    }

    /// Routes one RFCOMM event from the shared session to this engine.
    ///
    /// The caller must route by server channel or DLCI; an enclosing stack does
    /// this before calling.
    pub fn handle_rfcomm_event(&mut self, now: Instant, event: &RfcommEvent<'_>) {
        match event {
            RfcommEvent::ChannelOpened { .. }
                if !matches!(
                    self.engine.state(),
                    HspState::Connecting | HspState::Listening
                ) =>
            {
                return;
            }
            RfcommEvent::Data { dlci, .. } if self.engine.dlci() != Some(*dlci) => return,
            RfcommEvent::Closed { dlci, .. } if *dlci != 0 && self.engine.dlci() != Some(*dlci) => {
                return;
            }
            _ => {}
        }
        self.engine.handle_rfcomm_event(now, *event);
    }

    /// Returns the next queued action.
    pub fn poll_action<'b, const D: usize, const T: usize, const R: usize, const E: usize>(
        &'b mut self,
        rfcomm: &'b mut RfcommSession<D, T, R, E>,
    ) -> Option<HspAction<'b>> {
        self.engine.poll_action(rfcomm)
    }

    /// Returns the next SDP or synchronous-link action of the profile itself.
    ///
    /// A caller that shares one RFCOMM session between profiles drives that
    /// session separately, so its congestion does not hold up the audio.
    pub fn poll_own_action(&mut self) -> Option<HspAction<'_>> {
        self.engine.poll_own_action()
    }

    /// Returns the next application event.
    pub fn poll_event(&mut self) -> Option<HspEvent> {
        self.engine.poll_event()
    }

    /// Flushes queued AT lines into `rfcomm`.
    pub fn flush<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) {
        self.engine.flush_at(rfcomm);
    }

    /// Expires the profile timers and flushes queued AT lines.
    pub fn handle_timeout<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        now: Instant,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) {
        self.engine.flush_at(rfcomm);
        self.engine.handle_timeout(now);
    }

    /// Returns the next profile deadline.
    pub fn next_deadline(&self) -> Option<Instant> {
        self.engine.next_deadline()
    }

    /// Disconnects the HSP service.
    pub fn disconnect<const D: usize, const T: usize, const R: usize, const E: usize>(
        &mut self,
        now: Instant,
        rfcomm: &mut RfcommSession<D, T, R, E>,
    ) -> Result<(), Error> {
        self.engine.disconnect(now, rfcomm)
    }

    /// Returns whether the profile is listening for an inbound SLC.
    #[must_use]
    pub const fn is_listening(&self) -> bool {
        self.engine.is_listening()
    }

    /// Returns the advertised RFCOMM server channel.
    #[must_use]
    pub fn server_channel(&self) -> ServerChannel {
        self.engine.config().server_channel
    }

    /// Returns whether this core owns `server_channel` and is listening on it.
    #[must_use]
    pub fn owns_channel(&self, server_channel: ServerChannel) -> bool {
        self.is_listening() && self.server_channel() == server_channel
    }

    /// Returns the local role.
    #[must_use]
    pub const fn role(&self) -> HspRole {
        self.engine.role()
    }

    /// Returns the configuration.
    #[must_use]
    pub fn config(&self) -> HspConfig {
        self.engine.config()
    }

    /// Returns the current state.
    #[must_use]
    pub const fn state(&self) -> HspState {
        self.engine.state()
    }

    /// Returns the bound ACL connection handle.
    pub fn handle(&self) -> Option<ConnHandle> {
        self.engine.handle()
    }

    /// Returns the open RFCOMM DLCI.
    pub fn dlci(&self) -> Option<u8> {
        self.engine.dlci()
    }

    /// Returns whether the Service Level Connection is open.
    #[must_use]
    pub fn is_connected(&self) -> bool {
        self.engine.is_connected()
    }

    /// Returns whether the SCO audio link is up.
    #[must_use]
    pub fn is_audio_active(&self) -> bool {
        self.engine.is_audio_active()
    }

    /// Returns the local speaker gain.
    #[must_use]
    pub fn speaker_gain(&self) -> u8 {
        self.engine.speaker_gain()
    }

    /// Returns the local microphone gain.
    #[must_use]
    pub fn microphone_gain(&self) -> u8 {
        self.engine.microphone_gain()
    }

    /// Returns the most recent gains requested by the peer.
    #[must_use]
    pub fn peer_gains(&self) -> (u8, u8) {
        self.engine.peer_gains()
    }

    /// Returns the number of dropped application events.
    #[must_use]
    pub fn events_dropped(&self) -> u32 {
        self.engine.events_dropped()
    }

    /// Returns the number of malformed AT lines observed.
    #[must_use]
    pub fn protocol_errors(&self) -> u32 {
        self.engine.protocol_errors()
    }

    /// Returns the number of PCM samples buffered for transmission.
    #[must_use]
    pub fn buffered_samples(&self) -> usize {
        self.engine.buffered_samples()
    }

    /// Writes 8-bit PCM to the transmit ring.
    pub fn write_pcm(&mut self, samples: &[i8]) -> Result<usize, Error> {
        self.engine.write_pcm(samples)
    }

    /// Reads received 8-bit PCM from the receive ring.
    #[must_use]
    pub fn read_pcm(&mut self, out: &mut [i8]) -> usize {
        self.engine.read_pcm(out)
    }

    /// Queues a ring indication.
    pub fn ring(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.ring(now)
    }

    /// Sends `AT+CKPD`.
    pub fn press_button(&mut self, now: Instant, duration: u8) -> Result<(), Error> {
        self.engine.press_button(now, duration)
    }

    /// Answers the active call.
    pub fn answer(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.answer(now)
    }

    /// Hangs up the active call.
    pub fn hang_up(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.hang_up(now)
    }

    /// Sets the local speaker gain.
    pub fn set_speaker_gain(&mut self, now: Instant, gain: u8) -> Result<(), Error> {
        self.engine.set_speaker_gain(now, gain)
    }

    /// Sets the local microphone gain.
    pub fn set_microphone_gain(&mut self, now: Instant, gain: u8) -> Result<(), Error> {
        self.engine.set_microphone_gain(now, gain)
    }
}
