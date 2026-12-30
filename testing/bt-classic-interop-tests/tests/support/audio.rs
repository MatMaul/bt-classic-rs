//! Audio fixtures shared by the live HFP and HSP interoperability tests.
//!
//! Both profiles exchange the same narrow-band PCM sequence over the virtual
//! SCO link, so the packet count, sample count, and payload live here.

/// The number of SCO packets each side sends in an audio session.
pub const AUDIO_PACKETS: u32 = 8;

/// Octets carried by one narrow-band SCO packet.
pub const AUDIO_PACKET_BYTES: usize = 60;

/// Octets exchanged in each direction, which is what the peers count.
pub const AUDIO_BYTES: usize = AUDIO_PACKETS as usize * AUDIO_PACKET_BYTES;

/// Samples exchanged in each direction. The link carries 16-bit linear PCM.
pub const AUDIO_SAMPLES: usize = AUDIO_BYTES / 2;

/// Interleaved 16-bit samples carried by one wideband mSBC SCO packet.
pub const MSBC_SAMPLES_PER_PACKET: usize = 120;

/// Total 16-bit PCM samples exchanged in each direction for an mSBC session.
pub const MSBC_AUDIO_SAMPLES: usize = AUDIO_PACKETS as usize * MSBC_SAMPLES_PER_PACKET;

/// The deterministic PCM sequence both sides exchange.
///
/// These are the high octets of the samples. The low octets are zero, and the
/// peers check both.
pub fn audio_payload() -> Vec<i8> {
    (0..AUDIO_SAMPLES)
        .map(|index| ((index * 3) & 0xff) as i8)
        .collect()
}

/// The deterministic 16-bit PCM fixture both mSBC sides exchange.
///
/// It is a repeating sawtooth between -16000 and +15000, which gives the SBC
/// encoder a non-trivial signal without relying on a random source. The BTstack
/// peer defines the identical sequence in `hfp_audio_fixture_sample`.
pub fn audio_payload_i16() -> Vec<i16> {
    (0..MSBC_AUDIO_SAMPLES)
        .map(|index| {
            let phase = (index % 32) as i32;
            ((phase - 16) * 1000) as i16
        })
        .collect()
}
