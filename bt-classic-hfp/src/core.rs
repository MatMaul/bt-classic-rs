//! The session-less HFP core used by composed applications.

use bt_classic_core::Event;
use bt_classic_core::pcm::PcmBuffers;
use bt_classic_rfcomm::{RfcommEvent, RfcommSession, ServerChannel};
use bt_core::{BdAddr, ConnHandle, Instant};

use crate::at::PhoneNumber;
use crate::session::Engine;
use crate::{
    AudioCodec, CallState, DEFAULT_MAX_EVENTS, DEFAULT_SCO_PACKET, Error, HfpAction, HfpConfig,
    HfpEvent, HfpRole, HfpState, Indicators,
};

/// An HFP engine without an owned RFCOMM session.
///
/// The caller owns the shared [`bt_classic_rfcomm::RfcommSession`] and passes it
/// to the session operations. This lets a composed application route one
/// multiplexer across HFP, HSP, SPP, and the OBEX profiles.
///
/// The role is fixed at construction with [`HfpRole`]. Use
/// [`HfpAudioGateway`](crate::HfpAudioGateway) or
/// [`HfpHandsFree`](crate::HfpHandsFree) when a dedicated session is acceptable.
pub struct HfpCore<
    'a,
    const SCO_PACKET: usize = DEFAULT_SCO_PACKET,
    const EVENTS: usize = DEFAULT_MAX_EVENTS,
> {
    pub(crate) engine: Engine<'a, SCO_PACKET, EVENTS>,
}

impl<'a, const SCO_PACKET: usize, const EVENTS: usize> HfpCore<'a, SCO_PACKET, EVENTS> {
    /// Creates an HFP core over caller-provided PCM rings.
    pub fn new(role: HfpRole, config: HfpConfig, pcm: PcmBuffers<'a, i16>) -> Result<Self, Error> {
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
                    HfpState::Connecting | HfpState::Listening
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
    ) -> Option<HfpAction<'b>> {
        self.engine.poll_action(rfcomm)
    }

    /// Returns the next SDP or synchronous-link action of the profile itself.
    ///
    /// A caller that shares one RFCOMM session between profiles drives that
    /// session separately, so its congestion does not hold up the audio.
    pub fn poll_own_action(&mut self) -> Option<HfpAction<'_>> {
        self.engine.poll_own_action()
    }

    /// Returns the next application event.
    pub fn poll_event(&mut self) -> Option<HfpEvent> {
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

    /// Disconnects the HFP service.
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
    pub const fn role(&self) -> HfpRole {
        self.engine.role()
    }

    /// Returns the configuration.
    #[must_use]
    pub fn config(&self) -> HfpConfig {
        self.engine.config()
    }

    /// Returns the current state.
    #[must_use]
    pub const fn state(&self) -> HfpState {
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

    /// Returns the negotiated speech codec.
    #[must_use]
    pub fn codec(&self) -> AudioCodec {
        self.engine.codec()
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

    /// Returns the peer feature mask.
    #[must_use]
    pub fn peer_features(&self) -> u32 {
        self.engine.peer_features()
    }

    /// Returns the current call state.
    #[must_use]
    pub fn call_state(&self) -> CallState {
        self.engine.call_state()
    }

    /// Returns the current indicator values.
    #[must_use]
    pub fn indicators(&self) -> Indicators {
        self.engine.indicators()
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

    /// Writes 16-bit PCM to the transmit ring.
    pub fn write_pcm_i16(&mut self, samples: &[i16]) -> Result<usize, Error> {
        self.engine.write_pcm_i16(samples)
    }

    /// Reads received 8-bit PCM from the receive ring.
    #[must_use]
    pub fn read_pcm(&mut self, out: &mut [i8]) -> usize {
        self.engine.read_pcm(out)
    }

    /// Reads received 16-bit PCM from the receive ring.
    #[must_use]
    pub fn read_pcm_i16(&mut self, out: &mut [i16]) -> usize {
        self.engine.read_pcm_i16(out)
    }

    /// Queues an incoming call indication, optionally with caller ID.
    pub fn incoming_call(
        &mut self,
        now: Instant,
        number: Option<PhoneNumber>,
    ) -> Result<(), Error> {
        self.engine.incoming_call(now, number)
    }

    /// Queues a caller-ID indication.
    pub fn clip(&mut self, now: Instant, number: PhoneNumber) -> Result<(), Error> {
        self.engine.clip(now, number)
    }

    /// Queues a ring indication.
    pub fn ring(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.ring(now)
    }

    /// Updates the call state and queues the matching indicators.
    pub fn set_call_state(&mut self, now: Instant, state: CallState) -> Result<(), Error> {
        self.engine.set_call_state(now, state)
    }

    /// Updates the service indicator.
    pub fn set_service(&mut self, now: Instant, value: u8) -> Result<(), Error> {
        self.engine.set_service(now, value)
    }

    /// Updates the signal-strength indicator.
    pub fn set_signal(&mut self, now: Instant, value: u8) -> Result<(), Error> {
        self.engine.set_signal(now, value)
    }

    /// Updates the battery indicator.
    pub fn set_battery(&mut self, now: Instant, value: u8) -> Result<(), Error> {
        self.engine.set_battery(now, value)
    }

    /// Updates the roaming indicator.
    pub fn set_roam(&mut self, now: Instant, value: u8) -> Result<(), Error> {
        self.engine.set_roam(now, value)
    }

    /// Answers the active call.
    pub fn answer(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.answer(now)
    }

    /// Hangs up the active call.
    pub fn hang_up(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.hang_up(now)
    }

    /// Dials `number`.
    pub fn dial(&mut self, now: Instant, number: PhoneNumber) -> Result<(), Error> {
        self.engine.dial(now, number)
    }

    /// Requests a redial.
    pub fn redial(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.redial(now)
    }

    /// Puts the active call on hold.
    pub fn hold(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.hold(now)
    }

    /// Releases held calls and accepts a waiting call.
    pub fn release(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.release(now)
    }

    /// Starts SCO audio.
    pub fn start_audio(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.start_audio(now)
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
