//! Caller-owned PCM rings.

use super::*;

impl<'a, const SCO_PACKET: usize, const EVENTS: usize> Engine<'a, SCO_PACKET, EVENTS> {
    pub(crate) fn write_pcm(&mut self, samples: &[i8]) -> Result<usize, Error> {
        let mut written = 0;
        for &sample in samples {
            if self.tx_pcm.push_back(sample as u8).is_err() {
                break;
            }
            written += 1;
        }
        if written > 0 {
            self.tx_underrun_reported = false;
        }
        if written < samples.len() {
            warn!(
                "hsp",
                "pcm overrun",
                dec("frames", (samples.len() - written) as u32)
            );
            if let Some(handle) = self.handle {
                self.emit(HspEvent::PcmOverrun {
                    handle,
                    frames: samples.len() - written,
                });
            }
        }
        Ok(written)
    }

    #[must_use]
    pub(crate) fn read_pcm(&mut self, out: &mut [i8]) -> usize {
        let mut read = 0;
        while read < out.len() {
            match self.rx_pcm.pop_front() {
                Some(byte) => {
                    out[read] = byte as i8;
                    read += 1;
                }
                None => break,
            }
        }
        if read < out.len() && self.is_audio_active() && !self.rx_underrun_reported {
            self.rx_underrun_reported = true;
            warn!(
                "hsp",
                "pcm underrun",
                dec("frames", (out.len() - read) as u32)
            );
            if let Some(handle) = self.handle {
                self.emit(HspEvent::PcmUnderrun {
                    handle,
                    frames: out.len() - read,
                });
            }
        }
        read
    }

    // ---- Polling -------------------------------------------------------
}
