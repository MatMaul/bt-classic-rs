//! Codec negotiation.

use super::*;

impl<'a, const SCO_PACKET: usize, const EVENTS: usize> Engine<'a, SCO_PACKET, EVENTS> {
    pub(super) fn codec_negotiation_supported(&self) -> bool {
        if !self.config.codecs.msbc {
            return false;
        }
        match self.role {
            HfpRole::HandsFree => self.peer_features & AG_FEATURE_CODEC_NEGOTIATION != 0,
            HfpRole::AudioGateway => self.peer_features & HF_FEATURE_CODEC_NEGOTIATION != 0,
        }
    }

    pub(super) fn select_codec(&self) -> AudioCodec {
        if !self.codec_negotiation_supported() {
            return AudioCodec::Cvsd;
        }
        if self.peer_codecs & (1 << 2) != 0 {
            AudioCodec::Msbc
        } else {
            AudioCodec::Cvsd
        }
    }

    pub(super) fn select_codec_state(&mut self, codec: AudioCodec) {
        info!("hfp", "codec selected", u8("codec", codec.id()));
        self.selected_codec = codec;
        self.encoder.reset();
        self.decoder.reset();
        self.tx_pcm.clear();
        self.rx_pcm.clear();
        self.next_audio = None;
        self.tx_underrun_reported = false;
        self.rx_underrun_reported = false;
    }

    pub(super) fn sco_params(&self, codec: AudioCodec) -> ScoParams {
        match codec {
            AudioCodec::Cvsd => self.config.sco_cvsd,
            AudioCodec::Msbc => self.config.sco_msbc,
        }
    }
}
