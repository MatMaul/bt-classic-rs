//! PCM ring buffers and audio transfer.

use super::*;

impl<'a, const SCO_PACKET: usize, const EVENTS: usize> Engine<'a, SCO_PACKET, EVENTS> {
    pub(crate) fn write_pcm(&mut self, samples: &[i8]) -> Result<usize, Error> {
        let mut written = 0;
        for &sample in samples {
            if self.tx_pcm.push_back(i16::from(sample) << 8).is_err() {
                break;
            }
            written += 1;
        }
        self.finish_write(written, samples.len());
        Ok(written)
    }

    pub(crate) fn write_pcm_i16(&mut self, samples: &[i16]) -> Result<usize, Error> {
        let mut written = 0;
        for &sample in samples {
            if self.tx_pcm.push_back(sample).is_err() {
                break;
            }
            written += 1;
        }
        self.finish_write(written, samples.len());
        Ok(written)
    }

    pub(super) fn finish_write(&mut self, written: usize, total: usize) {
        if written > 0 {
            self.tx_underrun_reported = false;
        }
        if written < total {
            warn!(
                "hfp",
                "pcm overrun",
                dec("frames", (total - written) as u32)
            );
            if let Some(handle) = self.handle {
                self.emit(HfpEvent::PcmOverrun {
                    handle,
                    frames: total - written,
                });
            }
        }
    }

    #[must_use]
    pub(crate) fn read_pcm(&mut self, out: &mut [i8]) -> usize {
        let mut read = 0;
        while read < out.len() {
            match self.rx_pcm.pop_front() {
                Some(sample) => {
                    out[read] = (sample >> 8) as i8;
                    read += 1;
                }
                None => break,
            }
        }
        self.finish_read(read, out.len());
        read
    }

    #[must_use]
    pub(crate) fn read_pcm_i16(&mut self, out: &mut [i16]) -> usize {
        let mut read = 0;
        while read < out.len() {
            match self.rx_pcm.pop_front() {
                Some(sample) => {
                    out[read] = sample;
                    read += 1;
                }
                None => break,
            }
        }
        self.finish_read(read, out.len());
        read
    }

    pub(super) fn finish_read(&mut self, read: usize, total: usize) {
        if read < total && self.is_audio_active() && !self.rx_underrun_reported {
            self.rx_underrun_reported = true;
            warn!("hfp", "pcm underrun", dec("frames", (total - read) as u32));
            if let Some(handle) = self.handle {
                self.emit(HfpEvent::PcmUnderrun {
                    handle,
                    frames: total - read,
                });
            }
        }
    }
}
