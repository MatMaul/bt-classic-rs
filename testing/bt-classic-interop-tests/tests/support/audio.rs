//! Audio fixtures shared by the live HFP and HSP interoperability tests.
//!
//! Both profiles exchange the same narrow-band PCM sequence over the virtual
//! SCO link, so the packet count, sample count, and payload live here.

/// The number of SCO packets each side sends in an audio session.
pub const AUDIO_PACKETS: u32 = 8;

/// Samples carried by one narrow-band SCO packet.
pub const AUDIO_SAMPLES_PER_PACKET: usize = 60;

/// Total PCM bytes exchanged in each direction.
pub const AUDIO_BYTES: usize = AUDIO_PACKETS as usize * AUDIO_SAMPLES_PER_PACKET;

/// The deterministic PCM sequence both sides exchange.
pub fn audio_payload() -> Vec<i8> {
    (0..AUDIO_BYTES)
        .map(|index| ((index * 3) & 0xff) as i8)
        .collect()
}
