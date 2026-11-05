//! The HFP Audio Gateway facade.

use bt_classic_core::{BdAddr, Error as CoreError, Instant, Profile, StackOps};

use super::at::PhoneNumber;
use super::session::{Engine, Rfcomm};
use super::{CallState, DEFAULT_MAX_EVENTS, DEFAULT_SCO_PACKET, HfpConfig, HfpFacade, HfpRole};
use crate::error::Error;
use bt_classic_core::pcm::PcmBuffers;

/// A sans-IO HFP Audio Gateway.
///
/// The PCM rings borrow their storage from the caller through [`PcmBuffers`].
/// `SCO_PACKET` is the largest narrowband audio packet the facade can return,
/// and `EVENTS` bounds the event queue.
pub struct HfpAudioGateway<
    'a,
    const SCO_PACKET: usize = DEFAULT_SCO_PACKET,
    const EVENTS: usize = DEFAULT_MAX_EVENTS,
> {
    pub(super) engine: Engine<'a, SCO_PACKET, EVENTS>,
    pub(super) rfcomm: Rfcomm,
}

/// The default Audio Gateway capacities.
pub type DefaultHfpAudioGateway<'a> = HfpAudioGateway<'a, DEFAULT_SCO_PACKET, DEFAULT_MAX_EVENTS>;

impl<'a, const SCO_PACKET: usize, const EVENTS: usize> HfpAudioGateway<'a, SCO_PACKET, EVENTS> {
    /// Creates an Audio Gateway over caller-provided PCM rings.
    pub fn new(config: HfpConfig, pcm: PcmBuffers<'a, i16>) -> Result<Self, Error> {
        let rfcomm = Rfcomm::new(config.rfcomm)?;
        Ok(Self {
            engine: Engine::new(HfpRole::AudioGateway, config, pcm)?,
            rfcomm,
        })
    }

    /// Registers the RFCOMM PSM with the session's policy.
    pub fn register_psms(&self, stack: &mut impl StackOps) -> Result<(), CoreError> {
        self.rfcomm.register_psms(stack)
    }

    /// Starts listening on the configured RFCOMM server channel.
    pub fn listen(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.listen(now, &mut self.rfcomm)
    }

    /// Initiates the service-level connection to the Hands-Free unit at `addr`.
    ///
    /// The peer's Hands-Free record is discovered through SDP and its RFCOMM
    /// server channel is opened from our side. An HF that opens the SLC itself
    /// is still served through [`Self::listen`].
    pub fn connect(&mut self, now: Instant, addr: BdAddr) -> Result<(), Error> {
        self.engine.connect(now, addr)
    }

    /// Sends `RING`.
    pub fn ring(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.ring(now)
    }

    /// Reports an incoming call and sends `RING`.
    ///
    /// When `number` is present, a `+CLIP` result is sent first.
    pub fn incoming_call(
        &mut self,
        now: Instant,
        number: Option<PhoneNumber>,
    ) -> Result<(), Error> {
        self.engine.incoming_call(now, number)
    }

    /// Sends a `+CLIP` calling line identity result.
    pub fn clip(&mut self, now: Instant, number: PhoneNumber) -> Result<(), Error> {
        self.engine.clip(now, number)
    }

    /// Publishes a new call state through the HFP indicators.
    pub fn set_call_state(&mut self, now: Instant, state: CallState) -> Result<(), Error> {
        self.engine.set_call_state(now, state)
    }

    /// Publishes the network service indicator.
    pub fn set_service(&mut self, now: Instant, value: u8) -> Result<(), Error> {
        self.engine.set_service(now, value)
    }

    /// Publishes the signal-strength indicator.
    pub fn set_signal(&mut self, now: Instant, value: u8) -> Result<(), Error> {
        self.engine.set_signal(now, value)
    }

    /// Publishes the battery-charge indicator.
    pub fn set_battery(&mut self, now: Instant, value: u8) -> Result<(), Error> {
        self.engine.set_battery(now, value)
    }

    /// Publishes the roaming indicator.
    pub fn set_roam(&mut self, now: Instant, value: u8) -> Result<(), Error> {
        self.engine.set_roam(now, value)
    }

    /// Answers a call by marking it active and setting up audio.
    pub fn answer(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.answer(now)
    }

    /// Hangs up by marking the call idle and tearing down audio.
    pub fn hang_up(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.hang_up(now)
    }

    /// Sends `+VGS: <gain>`.
    pub fn set_speaker_gain(&mut self, now: Instant, gain: u8) -> Result<(), Error> {
        self.engine.set_speaker_gain(now, gain)
    }

    /// Sends `+VGM: <gain>`.
    pub fn set_microphone_gain(&mut self, now: Instant, gain: u8) -> Result<(), Error> {
        self.engine.set_microphone_gain(now, gain)
    }

    /// Starts SCO/eSCO setup, negotiating the codec first when possible.
    pub fn start_audio(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.start_audio(now)
    }
}

impl<'a, const SCO_PACKET: usize, const EVENTS: usize> Profile
    for HfpAudioGateway<'a, SCO_PACKET, EVENTS>
{
    type Error = Error;

    fn register(&self, stack: &mut impl StackOps) -> Result<(), CoreError> {
        self.register_psms(stack)
    }

    fn listen(&mut self, now: Instant) -> Result<(), Error> {
        HfpAudioGateway::listen(self, now)
    }

    fn is_listening(&self) -> bool {
        self.engine.is_listening()
    }

    fn next_deadline(&self) -> Option<Instant> {
        <Self as HfpFacade>::next_deadline(self)
    }
}
