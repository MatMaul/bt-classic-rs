//! The HSP Headset facade.

use bt_classic_core::{BdAddr, Instant};

use super::session::{Engine, Rfcomm};
use super::{DEFAULT_MAX_EVENTS, DEFAULT_SCO_PACKET, HspConfig, HspRole};
use crate::error::Error;
use bt_classic_core::pcm::PcmBuffers;

/// A sans-IO HSP Headset.
///
/// The PCM rings borrow their storage from the caller through [`PcmBuffers`].
/// `SCO_PACKET` is the largest audio packet the facade can return, and `EVENTS`
/// bounds the event queue.
pub struct HspHeadset<
    'a,
    const SCO_PACKET: usize = DEFAULT_SCO_PACKET,
    const EVENTS: usize = DEFAULT_MAX_EVENTS,
> {
    pub(super) engine: Engine<'a, SCO_PACKET, EVENTS>,
    pub(super) rfcomm: Rfcomm,
}

/// The default Headset capacities.
pub type DefaultHspHeadset<'a> = HspHeadset<'a, DEFAULT_SCO_PACKET, DEFAULT_MAX_EVENTS>;

impl<'a, const SCO_PACKET: usize, const EVENTS: usize> HspHeadset<'a, SCO_PACKET, EVENTS> {
    /// Creates a Headset over caller-provided PCM rings.
    pub fn new(config: HspConfig, pcm: PcmBuffers<'a, u8>) -> Result<Self, Error> {
        let rfcomm = Rfcomm::new(config.rfcomm)?;
        Ok(Self {
            engine: Engine::new(HspRole::Headset, config, pcm)?,
            rfcomm,
        })
    }

    /// Connects to the Audio Gateway at `addr`.
    ///
    /// SDP discovery starts as soon as the ACL handle is known through
    /// [`Event::Connected`](bt_classic_core::Event::Connected).
    pub fn connect(&mut self, now: Instant, addr: BdAddr) -> Result<(), Error> {
        self.engine.connect(now, addr)
    }

    /// Starts accepting an Audio-Gateway-initiated service-level connection on
    /// the configured RFCOMM server channel.
    pub fn listen(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.listen(now, &mut self.rfcomm)
    }

    /// Sends `AT+CKPD=<duration>`.
    pub fn press_button(&mut self, now: Instant, duration: u8) -> Result<(), Error> {
        self.engine.press_button(now, duration)
    }

    /// Answers a call by sending `AT+CKPD=200`.
    pub fn answer(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.answer(now)
    }

    /// Hangs up by sending `AT+CKPD=200` and tearing down SCO audio.
    pub fn hang_up(&mut self, now: Instant) -> Result<(), Error> {
        self.engine.hang_up(now)
    }

    /// Sends `AT+VGS=<gain>`.
    pub fn set_speaker_gain(&mut self, now: Instant, gain: u8) -> Result<(), Error> {
        self.engine.set_speaker_gain(now, gain)
    }

    /// Sends `AT+VGM=<gain>`.
    pub fn set_microphone_gain(&mut self, now: Instant, gain: u8) -> Result<(), Error> {
        self.engine.set_microphone_gain(now, gain)
    }

    /// Returns whether the discovered Audio Gateway supports volume control.
    pub const fn peer_volume_control(&self) -> Option<bool> {
        self.engine.peer_volume_control()
    }
}
