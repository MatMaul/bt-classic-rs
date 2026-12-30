//! Engine construction and role commands.

use super::*;

impl<'a, const SCO_PACKET: usize, const EVENTS: usize> Engine<'a, SCO_PACKET, EVENTS> {
    pub(crate) fn new(
        role: HfpRole,
        config: HfpConfig,
        pcm: PcmBuffers<'a, i16>,
    ) -> Result<Self, Error> {
        config.validate()?;
        // A packet has to hold at least one 16-bit sample.
        if SCO_PACKET < 2 {
            return Err(Error::InvalidParameter);
        }
        let (tx_pcm, rx_pcm) = pcm.into_parts();
        let discovery = match role {
            HfpRole::HandsFree => discovery(),
            HfpRole::AudioGateway => sdp::discovery_for_audio_gateway(),
        }
        .with_max_bytes(config.sdp_max_bytes);
        Ok(Self {
            role,
            config,
            discovery,
            at: AtParser::new(),
            at_tx: ByteQueue::new(),
            now: Instant::ZERO,
            handle: None,
            addr: None,
            dlci: None,
            sco_handle: None,
            state: HfpState::Idle,
            connect_requested: false,
            listening: false,
            awaiting_security: false,
            security: SecurityState::NONE,
            session_active: false,
            slc_established: false,
            peer_features: 0,
            peer_profile_version: 0,
            peer_chld: 0,
            peer_codecs: 1 << 1,
            indicator_layout: IndicatorLayout::DEFAULT,
            indicator_mode: false,
            peer_cli: false,
            indicators: Indicators::DEFAULT,
            call_state: CallState::Idle,
            hf_pending: HfPending::None,
            hf_optional_clip: false,
            hf_optional_ccwa: false,
            hf_optional_nrec: false,
            hf_optional_cmee: false,
            ag_await: AgAwait::None,
            local_speaker_gain: config.speaker_gain,
            local_microphone_gain: config.microphone_gain,
            peer_speaker_gain: config.speaker_gain,
            peer_microphone_gain: config.microphone_gain,
            selected_codec: AudioCodec::Cvsd,
            tx_pcm: PcmRing::new(tx_pcm),
            rx_pcm: PcmRing::new(rx_pcm),
            encoder: MsbcEncoder::new(),
            decoder: MsbcDecoder::new(),
            tx_pcm_scratch: [0; MSBC_PCM_SAMPLES],
            rx_pcm_scratch: [0; MSBC_PCM_SAMPLES],
            tx_scratch: [0; SCO_PACKET],
            next_audio: None,
            tx_underrun_reported: false,
            rx_underrun_reported: false,
            sco_pending: false,
            sco_sample_octets: ScoParams::cvsd().pcm_sample_octets(),
            sco_setup_fallback: false,
            control: Deque::new(),
            events: Deque::new(),
            events_dropped: 0,
            protocol_errors: 0,
        })
    }

    #[must_use]
    pub(crate) const fn role(&self) -> HfpRole {
        self.role
    }

    #[must_use]
    pub(crate) const fn config(&self) -> HfpConfig {
        self.config
    }

    #[must_use]
    pub(crate) const fn state(&self) -> HfpState {
        self.state
    }

    pub(crate) const fn handle(&self) -> Option<ConnHandle> {
        self.handle
    }

    pub(crate) const fn dlci(&self) -> Option<u8> {
        self.dlci
    }

    #[must_use]
    pub(crate) const fn is_connected(&self) -> bool {
        self.slc_established
    }

    #[must_use]
    pub(crate) const fn is_listening(&self) -> bool {
        self.listening
    }

    #[must_use]
    pub(crate) const fn is_audio_active(&self) -> bool {
        self.sco_handle.is_some()
    }

    #[must_use]
    pub(crate) const fn codec(&self) -> AudioCodec {
        self.selected_codec
    }

    #[must_use]
    pub(crate) const fn speaker_gain(&self) -> u8 {
        self.local_speaker_gain
    }

    #[must_use]
    pub(crate) const fn microphone_gain(&self) -> u8 {
        self.local_microphone_gain
    }

    #[must_use]
    pub(crate) const fn peer_gains(&self) -> (u8, u8) {
        (self.peer_speaker_gain, self.peer_microphone_gain)
    }

    #[must_use]
    pub(crate) const fn peer_features(&self) -> u32 {
        self.peer_features
    }

    #[must_use]
    pub(crate) const fn call_state(&self) -> CallState {
        self.call_state
    }

    #[must_use]
    pub(crate) const fn indicators(&self) -> Indicators {
        self.indicators
    }

    #[must_use]
    pub(crate) const fn events_dropped(&self) -> u32 {
        self.events_dropped
    }

    #[must_use]
    pub(crate) const fn protocol_errors(&self) -> u32 {
        self.protocol_errors
    }

    #[must_use]
    pub(crate) const fn buffered_samples(&self) -> usize {
        self.tx_pcm.len()
    }
}
