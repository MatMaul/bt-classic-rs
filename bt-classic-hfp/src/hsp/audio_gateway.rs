//! The HSP Audio Gateway facade.

use bt_classic_core::{BdAddr, Error as CoreError, Instant, Profile, StackOps};

use super::session::{Engine, Rfcomm};
use super::{DEFAULT_MAX_EVENTS, DEFAULT_SCO_PACKET, HspConfig, HspFacade, HspRole};
use crate::error::Error;
use bt_classic_core::pcm::PcmBuffers;

/// A sans-IO HSP Audio Gateway.
///
/// The PCM rings borrow their storage from the caller through [`PcmBuffers`].
/// `SCO_PACKET` is the largest audio packet the facade can return, and `EVENTS`
/// bounds the event queue.
pub struct HspAudioGateway<
    'a,
    const SCO_PACKET: usize = DEFAULT_SCO_PACKET,
    const EVENTS: usize = DEFAULT_MAX_EVENTS,
> {
    pub(super) engine: Engine<'a, SCO_PACKET, EVENTS>,
    pub(super) rfcomm: Rfcomm,
}

/// The default Audio Gateway capacities.
pub type DefaultHspAudioGateway<'a> = HspAudioGateway<'a, DEFAULT_SCO_PACKET, DEFAULT_MAX_EVENTS>;

impl<'a, const SCO_PACKET: usize, const EVENTS: usize> HspAudioGateway<'a, SCO_PACKET, EVENTS> {
    /// Creates an Audio Gateway over caller-provided PCM rings.
    pub fn new(config: HspConfig, pcm: PcmBuffers<'a, u8>) -> Result<Self, Error> {
        let rfcomm = Rfcomm::new(config.rfcomm)?;
        Ok(Self {
            engine: Engine::new(HspRole::AudioGateway, config, pcm)?,
            rfcomm,
        })
    }

    /// Registers the RFCOMM PSM with the session's policy.
    pub fn register_psms(&self, stack: &mut impl StackOps) -> Result<(), CoreError> {
        self.rfcomm.register_psms(stack)
    }

    /// Starts listening on the configured RFCOMM server channel.
    ///
    /// The session binds to the ACL handle when it becomes known through
    /// [`Event::Connected`](bt_classic_core::Event::Connected).
    pub fn listen(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.listen(now, &mut self.rfcomm)
    }

    /// Initiates the service-level connection to the headset at `addr`.
    ///
    /// The peer's Headset record is discovered through SDP and its RFCOMM
    /// server channel is opened from our side. A headset that opens the SLC
    /// itself is still served through [`Self::listen`].
    pub fn connect(&mut self, now: Instant, addr: BdAddr) -> Result<(), Error> {
        self.engine.connect(now, addr)
    }

    /// Sends `RING` to the headset.
    pub fn ring(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.ring(now)
    }

    /// Answers a call by setting up SCO audio.
    pub fn answer(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.answer(now)
    }

    /// Hangs up by tearing down SCO audio.
    pub fn hang_up(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.hang_up(now)
    }

    /// Sends `+VGS=<gain>`.
    pub fn set_speaker_gain(&mut self, now: Instant, gain: u8) -> Result<(), Error> {
        self.engine.set_speaker_gain(now, gain)
    }

    /// Sends `+VGM=<gain>`.
    pub fn set_microphone_gain(&mut self, now: Instant, gain: u8) -> Result<(), Error> {
        self.engine.set_microphone_gain(now, gain)
    }
}

impl<'a, const SCO_PACKET: usize, const EVENTS: usize> Profile
    for HspAudioGateway<'a, SCO_PACKET, EVENTS>
{
    type Error = Error;

    fn register(&self, stack: &mut impl StackOps) -> Result<(), CoreError> {
        self.register_psms(stack)
    }

    fn listen(&mut self, now: Instant) -> Result<(), Error> {
        HspAudioGateway::listen(self, now)
    }

    fn is_listening(&self) -> bool {
        self.engine.is_listening()
    }

    fn next_deadline(&self) -> Option<Instant> {
        <Self as HspFacade>::next_deadline(self)
    }
}
